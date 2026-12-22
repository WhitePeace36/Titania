/* test_wave_ao_sec_xml_sync_1439.c — Wave AO (1439) regression tests:
 *  1. LogonUserA/W NT AUTHORITY\{System,LocalService,NetworkService} Win11 parity:
 *     accepted/rejected accounts, UPN/domain/type/provider rules, TokenUser/Groups/
 *     Privileges/Owner/PrimaryGroup/Source/SessionId/ElevationType/IntegrityLevel,
 *     ImpersonateLoggedOnUser + GetUserNameA/W, RevertToSelf, NtCompareTokens.
 *  2. xmllite IXmlWriter/IXmlReader official vtable (WriteStartElement,
 *     WriteAttributeString, Flush) on both x86_64 and i386 (stack-safe __stdcall).
 *  3. Win11 MWMO_WAITALL AND semantics (threads signaled + empty queue -> WAIT_TIMEOUT)
 *     and deadlock-free message-pumping worker join loop.
 */
#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#include <windows.h>
#include <initguid.h>
#include <objbase.h>
#include <xmllite.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass, g_fail;
#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); } \
} while (0)

typedef LONG (WINAPI *pNtCompareTokens)(HANDLE, HANDLE, BOOLEAN *);

static BOOL has_group(const TOKEN_GROUPS *g, PSID sid, DWORD want_attr)
{
    for (DWORD i = 0; i < g->GroupCount; i++) {
        if (EqualSid(g->Groups[i].Sid, sid))
            return g->Groups[i].Attributes == want_attr;
    }
    return FALSE;
}

static int find_priv(const TOKEN_PRIVILEGES *p, const char *name, DWORD *attr_out)
{
    LUID luid;
    if (!LookupPrivilegeValueA(NULL, name, &luid)) return -1;
    for (DWORD i = 0; i < p->PrivilegeCount; i++) {
        if (p->Privileges[i].Luid.LowPart == luid.LowPart &&
            p->Privileges[i].Luid.HighPart == luid.HighPart) {
            if (attr_out) *attr_out = p->Privileges[i].Attributes;
            return 1;
        }
    }
    return 0;
}

static void check_svc_token(const char *acct, HANDLE tok, WELL_KNOWN_SID_TYPE expected_wk,
                            const char *expected_uname, const char *orig_uname)
{
    BYTE sid_buf[SECURITY_MAX_SID_SIZE];
    DWORD sid_sz = sizeof(sid_buf);
    CHECK(CreateWellKnownSid(expected_wk, NULL, sid_buf, &sid_sz), "%s CreateWellKnownSid", acct);

    BYTE buf[2048];
    DWORD sz = 0;

    /* TokenUser */
    memset(buf, 0, sizeof(buf));
    CHECK(GetTokenInformation(tok, TokenUser, buf, sizeof(buf), &sz) &&
          EqualSid(((TOKEN_USER *)buf)->User.Sid, sid_buf), "%s TokenUser", acct);

    /* TokenOwner & TokenPrimaryGroup */
    memset(buf, 0, sizeof(buf));
    CHECK(GetTokenInformation(tok, TokenOwner, buf, sizeof(buf), &sz) &&
          EqualSid(((TOKEN_OWNER *)buf)->Owner, sid_buf), "%s TokenOwner", acct);
    memset(buf, 0, sizeof(buf));
    CHECK(GetTokenInformation(tok, TokenPrimaryGroup, buf, sizeof(buf), &sz) &&
          EqualSid(((TOKEN_PRIMARY_GROUP *)buf)->PrimaryGroup, sid_buf), "%s TokenPrimaryGroup", acct);

    /* TokenType, TokenSessionId, TokenElevationType, TokenSource, TokenIntegrityLevel */
    DWORD dw = 0xdeadbeef;
    CHECK(GetTokenInformation(tok, TokenType, &dw, sizeof(dw), &sz) && dw == TokenPrimary,
          "%s TokenType=%lu", acct, dw);
    dw = 0xdeadbeef;
    CHECK(GetTokenInformation(tok, TokenSessionId, &dw, sizeof(dw), &sz) && dw == 0,
          "%s TokenSessionId=%lu", acct, dw);
    dw = 0xdeadbeef;
    CHECK(GetTokenInformation(tok, TokenElevationType, &dw, sizeof(dw), &sz) && dw == TokenElevationTypeDefault,
          "%s TokenElevationType=%lu", acct, dw);

    TOKEN_SOURCE src;
    memset(&src, 0, sizeof(src));
    CHECK(GetTokenInformation(tok, TokenSource, &src, sizeof(src), &sz) &&
          memcmp(src.SourceName, "Advapi  ", 8) == 0 &&
          (src.SourceIdentifier.LowPart != 0 || src.SourceIdentifier.HighPart != 0),
          "%s TokenSource=%.8s", acct, src.SourceName);

    BYTE sys_lbl[SECURITY_MAX_SID_SIZE];
    DWORD sys_lbl_sz = sizeof(sys_lbl);
    SID_IDENTIFIER_AUTHORITY ml_auth = SECURITY_MANDATORY_LABEL_AUTHORITY;
    PSID ml_sid = NULL;
    CHECK(AllocateAndInitializeSid(&ml_auth, 1, SECURITY_MANDATORY_SYSTEM_RID, 0, 0, 0, 0, 0, 0, 0, &ml_sid) && ml_sid,
          "%s alloc system label", acct);
    memset(buf, 0, sizeof(buf));
    CHECK(GetTokenInformation(tok, TokenIntegrityLevel, buf, sizeof(buf), &sz) &&
          ml_sid && EqualSid(((TOKEN_MANDATORY_LABEL *)buf)->Label.Sid, ml_sid),
          "%s TokenIntegrityLevel", acct);
    if (ml_sid) FreeSid(ml_sid);
    (void)sys_lbl; (void)sys_lbl_sz;

    /* TokenGroups */
    memset(buf, 0, sizeof(buf));
    CHECK(GetTokenInformation(tok, TokenGroups, buf, sizeof(buf), &sz), "%s TokenGroups", acct);
    TOKEN_GROUPS *tg = (TOKEN_GROUPS *)buf;
    BYTE wk_ev[SECURITY_MAX_SID_SIZE], wk_au[SECURITY_MAX_SID_SIZE], wk_ba[SECURITY_MAX_SID_SIZE],
         wk_bu[SECURITY_MAX_SID_SIZE], wk_lo[SECURITY_MAX_SID_SIZE];
    DWORD s1 = sizeof(wk_ev), s2 = sizeof(wk_au), s3 = sizeof(wk_ba), s4 = sizeof(wk_bu), s5 = sizeof(wk_lo);
    CreateWellKnownSid(WinWorldSid, NULL, wk_ev, &s1);
    CreateWellKnownSid(WinAuthenticatedUserSid, NULL, wk_au, &s2);
    CreateWellKnownSid(WinBuiltinAdministratorsSid, NULL, wk_ba, &s3);
    CreateWellKnownSid(WinBuiltinUsersSid, NULL, wk_bu, &s4);
    CreateWellKnownSid(WinLocalSid, NULL, wk_lo, &s5);
    DWORD mand = SE_GROUP_ENABLED | SE_GROUP_ENABLED_BY_DEFAULT | SE_GROUP_MANDATORY;
    CHECK(has_group(tg, wk_ev, mand), "%s Everyone group", acct);
    CHECK(has_group(tg, wk_au, mand), "%s Authenticated Users group", acct);
    if (expected_wk == WinLocalSystemSid) {
        CHECK(has_group(tg, wk_ba, SE_GROUP_ENABLED | SE_GROUP_ENABLED_BY_DEFAULT | SE_GROUP_OWNER),
              "%s Administrators group", acct);
    } else {
        CHECK(has_group(tg, wk_bu, mand), "%s Users group", acct);
        CHECK(has_group(tg, wk_lo, mand), "%s Local group", acct);
    }

    /* TokenPrivileges */
    memset(buf, 0, sizeof(buf));
    CHECK(GetTokenInformation(tok, TokenPrivileges, buf, sizeof(buf), &sz), "%s TokenPrivileges", acct);
    TOKEN_PRIVILEGES *tp = (TOKEN_PRIVILEGES *)buf;
    DWORD attr = 0;
    DWORD en = SE_PRIVILEGE_ENABLED_BY_DEFAULT | SE_PRIVILEGE_ENABLED;
    CHECK(find_priv(tp, "SeCreateTokenPrivilege", &attr) == 0, "%s no SeCreateTokenPrivilege", acct);
    CHECK(find_priv(tp, "SeAssignPrimaryTokenPrivilege", &attr) == 1 && attr == 0, "%s SeAssignPrimaryTokenPrivilege", acct);
    CHECK(find_priv(tp, "SeChangeNotifyPrivilege", &attr) == 1 && attr == en, "%s SeChangeNotifyPrivilege", acct);
    CHECK(find_priv(tp, "SeImpersonatePrivilege", &attr) == 1 && attr == en, "%s SeImpersonatePrivilege", acct);
    if (expected_wk == WinLocalSystemSid) {
        CHECK(find_priv(tp, "SeTcbPrivilege", &attr) == 1 && attr == en, "System SeTcbPrivilege");
        CHECK(find_priv(tp, "SeDebugPrivilege", &attr) == 1 && attr == en, "System SeDebugPrivilege");
        CHECK(find_priv(tp, "SeAuditPrivilege", &attr) == 1 && attr == en, "System SeAuditPrivilege");
        CHECK(find_priv(tp, "SeLockMemoryPrivilege", &attr) == 1 && attr == en, "System SeLockMemoryPrivilege");
        CHECK(find_priv(tp, "SeCreatePermanentPrivilege", &attr) == 1 && attr == en, "System SeCreatePermanentPrivilege");
        CHECK(find_priv(tp, "SeRemoteShutdownPrivilege", &attr) == 0, "System no SeRemoteShutdownPrivilege");
    } else if (expected_wk == WinLocalServiceSid) {
        CHECK(find_priv(tp, "SeTcbPrivilege", &attr) == 0, "LocalService no SeTcbPrivilege");
        CHECK(find_priv(tp, "SeSystemtimePrivilege", &attr) == 1 && attr == 0, "LocalService SeSystemtimePrivilege");
        CHECK(find_priv(tp, "SeAuditPrivilege", &attr) == 1 && attr == 0, "LocalService SeAuditPrivilege");
    } else {
        CHECK(find_priv(tp, "SeTcbPrivilege", &attr) == 0, "NetworkService no SeTcbPrivilege");
        CHECK(find_priv(tp, "SeSystemtimePrivilege", &attr) == 0, "NetworkService no SeSystemtimePrivilege");
        CHECK(find_priv(tp, "SeAuditPrivilege", &attr) == 1 && attr == 0, "NetworkService SeAuditPrivilege");
    }

    /* ImpersonateLoggedOnUser + GetUserNameA/W + RevertToSelf */
    CHECK(ImpersonateLoggedOnUser(tok), "%s ImpersonateLoggedOnUser", acct);
    char un[256] = { 0 };
    DWORD un_sz = sizeof(un);
    CHECK(GetUserNameA(un, &un_sz) && strcmp(un, expected_uname) == 0,
          "%s GetUserNameA got '%s' want '%s'", acct, un, expected_uname);
    WCHAR unw[256] = { 0 };
    DWORD unw_sz = 256;
    WCHAR expw[256] = { 0 };
    MultiByteToWideChar(CP_ACP, 0, expected_uname, -1, expw, 256);
    CHECK(GetUserNameW(unw, &unw_sz) && wcscmp(unw, expw) == 0, "%s GetUserNameW", acct);
    CHECK(RevertToSelf(), "%s RevertToSelf", acct);
    un_sz = sizeof(un);
    CHECK(GetUserNameA(un, &un_sz) && strcmp(un, orig_uname) == 0,
          "%s GetUserNameA restored '%s' vs '%s'", acct, un, orig_uname);
}

static void test_logon_user_nt_authority(void)
{
    char orig_un[256] = { 0 }, comp[256] = { 0 }, ns_un[260] = { 0 };
    DWORD n = sizeof(orig_un);
    CHECK(GetUserNameA(orig_un, &n), "GetUserNameA orig");
    n = sizeof(comp);
    CHECK(GetComputerNameA(comp, &n), "GetComputerNameA");
    snprintf(ns_un, sizeof(ns_un), "%s$", comp);

    HANDLE t_sys = NULL, t_ls = NULL, t_ns = NULL;
    SetLastError(0xdeadbeef);
    CHECK(LogonUserA("System", "NT AUTHORITY", NULL, LOGON32_LOGON_SERVICE, LOGON32_PROVIDER_DEFAULT, &t_sys) &&
          GetLastError() == 0 && t_sys, "LogonUserA System");
    SetLastError(0xdeadbeef);
    CHECK(LogonUserA("LocalService", "NT AUTHORITY", "", LOGON32_LOGON_SERVICE, LOGON32_PROVIDER_DEFAULT, &t_ls) &&
          GetLastError() == 0 && t_ls, "LogonUserA LocalService");
    SetLastError(0xdeadbeef);
    CHECK(LogonUserA("NetworkService", "NT AUTHORITY", "ignored-pw", LOGON32_LOGON_SERVICE, LOGON32_PROVIDER_WINNT50, &t_ns) &&
          GetLastError() == 0 && t_ns, "LogonUserA NetworkService");

    if (t_sys) check_svc_token("System", t_sys, WinLocalSystemSid, "SYSTEM", orig_un);
    if (t_ls) check_svc_token("LocalService", t_ls, WinLocalServiceSid, "LOCAL SERVICE", orig_un);
    if (t_ns) check_svc_token("NetworkService", t_ns, WinNetworkServiceSid, ns_un, orig_un);

    /* Review Finding 1: TokenLinkedToken on non-user service accounts -> ERROR_NO_SUCH_LOGON_SESSION (1312) */
    HANDLE svc_toks[3] = { t_sys, t_ls, t_ns };
    for (int i = 0; i < 3; i++) {
        if (!svc_toks[i]) continue;
        TOKEN_LINKED_TOKEN linked = { (HANDLE)(uintptr_t)0xdeadbeef };
        DWORD lsz = 0;
        SetLastError(0);
        BOOL lok = GetTokenInformation(svc_toks[i], TokenLinkedToken, &linked, sizeof(linked), &lsz);
        CHECK(!lok && GetLastError() == ERROR_NO_SUCH_LOGON_SESSION,
              "svc[%d] TokenLinkedToken ok=%d gle=%lu", i, lok, GetLastError());
    }

    /* Review Finding 2: SetTokenInformation(TokenOwner, BUILTIN\Administrators) on System token
     * respects BUILTIN\Administrators at slot 0 (allowed normally, rejected when disabled via CreateRestrictedToken) */
    if (t_sys) {
        BYTE ba_sid[SECURITY_MAX_SID_SIZE];
        DWORD ba_sz = sizeof(ba_sid);
        CHECK(CreateWellKnownSid(WinBuiltinAdministratorsSid, NULL, ba_sid, &ba_sz), "BA sid");
        HANDLE t_sys_dup = NULL;
        CHECK(DuplicateTokenEx(t_sys, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenPrimary, &t_sys_dup) && t_sys_dup,
              "DuplicateTokenEx System");
        if (t_sys_dup) {
            TOKEN_OWNER to = { ba_sid };
            CHECK(SetTokenInformation(t_sys_dup, TokenOwner, &to, sizeof(to)),
                  "SetTokenInformation(System, TokenOwner=BA) succeeds when BA enabled");
            CloseHandle(t_sys_dup);
        }
        SID_AND_ATTRIBUTES dis = { ba_sid, 0 };
        HANDLE t_sys_res = NULL;
        CHECK(CreateRestrictedToken(t_sys, 0, 1, &dis, 0, NULL, 0, NULL, &t_sys_res) && t_sys_res,
              "CreateRestrictedToken(System, disable BA)");
        if (t_sys_res) {
            TOKEN_OWNER to = { ba_sid };
            SetLastError(0);
            BOOL sok = SetTokenInformation(t_sys_res, TokenOwner, &to, sizeof(to));
            CHECK(!sok && GetLastError() == ERROR_INVALID_OWNER,
                  "SetTokenInformation(restricted System, TokenOwner=BA) ok=%d gle=%lu", sok, GetLastError());
            CloseHandle(t_sys_res);
        }
    }

    /* Review Finding 3: AuditComputeEffectivePolicyByToken on service-account token */
    if (t_sys) {
        typedef BOOLEAN (WINAPI *pAuditComputeByTok)(HANDLE, const GUID *, ULONG, void **);
        typedef VOID (WINAPI *pAuditFree)(void *);
        HMODULE adv = GetModuleHandleA("advapi32.dll");
        pAuditComputeByTok fn_acbt = adv ? (pAuditComputeByTok)GetProcAddress(adv, "AuditComputeEffectivePolicyByToken") : NULL;
        pAuditFree fn_afree = adv ? (pAuditFree)GetProcAddress(adv, "AuditFree") : NULL;
        CHECK(fn_acbt != NULL && fn_afree != NULL, "resolve AuditComputeEffectivePolicyByToken/AuditFree");
        if (fn_acbt && fn_afree) {
            static const GUID sub_logon = { 0x0CCE9215u, 0x69AEu, 0x11D9u, { 0xBD, 0xA3, 0x50, 0x50, 0x54, 0x50, 0x30, 0x30 } };
            void *pol = NULL;
            CHECK(fn_acbt(t_sys, &sub_logon, 1, &pol) && pol != NULL, "AuditComputeEffectivePolicyByToken(System)");
            if (pol) fn_afree(pol);
        }
    }

    /* LogonUserW + NtCompareTokens */
    HANDLE t_sys_w = NULL;
    SetLastError(0xdeadbeef);
    CHECK(LogonUserW(L"System", L"NT AUTHORITY", L"123456", LOGON32_LOGON_SERVICE, LOGON32_PROVIDER_DEFAULT, &t_sys_w) &&
          GetLastError() == 0 && t_sys_w, "LogonUserW System");
    pNtCompareTokens fn_cmp = (pNtCompareTokens)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtCompareTokens");
    if (fn_cmp && t_sys && t_ls && t_sys_w) {
        BOOLEAN eq = 0;
        CHECK(fn_cmp(t_sys, t_ls, &eq) == 0 && eq == FALSE, "NtCompareTokens(System, LocalService) == FALSE");
        CHECK(fn_cmp(t_sys, t_sys_w, &eq) == 0 && eq == TRUE, "NtCompareTokens(System, SystemW) == TRUE");
    }
    if (t_sys_w) CloseHandle(t_sys_w);
    if (t_sys) CloseHandle(t_sys);
    if (t_ls) CloseHandle(t_ls);
    if (t_ns) CloseHandle(t_ns);

    /* Rejection cases matching Win11 10.0.26100 */
    static const struct {
        const char *u, *d, *p;
        DWORD type, prov, err;
    } bad[] = {
        { "LocalSystem", "NT AUTHORITY", NULL, LOGON32_LOGON_SERVICE, LOGON32_PROVIDER_DEFAULT, ERROR_LOGON_FAILURE },
        { "Service", "NT AUTHORITY", NULL, LOGON32_LOGON_SERVICE, LOGON32_PROVIDER_DEFAULT, ERROR_LOGON_FAILURE },
        { "System", NULL, NULL, LOGON32_LOGON_SERVICE, LOGON32_PROVIDER_DEFAULT, ERROR_LOGON_FAILURE },
        { "System", ".", NULL, LOGON32_LOGON_SERVICE, LOGON32_PROVIDER_DEFAULT, ERROR_LOGON_FAILURE },
        { "System@NT AUTHORITY", NULL, NULL, LOGON32_LOGON_SERVICE, LOGON32_PROVIDER_DEFAULT, ERROR_LOGON_FAILURE },
        { "LocalService@NT AUTHORITY", NULL, NULL, LOGON32_LOGON_SERVICE, LOGON32_PROVIDER_DEFAULT, ERROR_LOGON_FAILURE },
        { "NetworkService@NT AUTHORITY", NULL, NULL, LOGON32_LOGON_SERVICE, LOGON32_PROVIDER_DEFAULT, ERROR_LOGON_FAILURE },
        { "System", "NT AUTHORITY", NULL, LOGON32_LOGON_INTERACTIVE, LOGON32_PROVIDER_DEFAULT, ERROR_LOGON_FAILURE },
        { "System", "NT AUTHORITY", NULL, LOGON32_LOGON_NETWORK, LOGON32_PROVIDER_DEFAULT, ERROR_LOGON_FAILURE },
        { "System", "NT AUTHORITY", NULL, LOGON32_LOGON_BATCH, LOGON32_PROVIDER_DEFAULT, ERROR_LOGON_FAILURE },
        { "System", "NT AUTHORITY", NULL, LOGON32_LOGON_UNLOCK, LOGON32_PROVIDER_DEFAULT, ERROR_LOGON_FAILURE },
        { "System", "NT AUTHORITY", NULL, LOGON32_LOGON_NETWORK_CLEARTEXT, LOGON32_PROVIDER_DEFAULT, ERROR_LOGON_FAILURE },
        { "System", "NT AUTHORITY", NULL, LOGON32_LOGON_SERVICE, LOGON32_PROVIDER_WINNT35, ERROR_LOGON_FAILURE },
        { "System", "NT AUTHORITY", NULL, LOGON32_LOGON_SERVICE, LOGON32_PROVIDER_WINNT40, ERROR_LOGON_FAILURE },
        { "System", "NT AUTHORITY", NULL, LOGON32_LOGON_SERVICE, LOGON32_PROVIDER_VIRTUAL, ERROR_ACCESS_DENIED },
    };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        HANDLE h = (HANDLE)(uintptr_t)0x1234;
        SetLastError(0xdeadbeef);
        BOOL ok = LogonUserA(bad[i].u, bad[i].d, bad[i].p, bad[i].type, bad[i].prov, &h);
        CHECK(!ok && GetLastError() == bad[i].err && h == NULL,
              "reject[%u] (%s/%s type=%lu prov=%lu) ok=%d gle=%lu h=%p",
              (unsigned)i, bad[i].u, bad[i].d ? bad[i].d : "(null)", bad[i].type, bad[i].prov, ok, GetLastError(), h);
    }
}

static void test_xmllite_writer_vtable_roundtrip(void)
{
    HMODULE xl = LoadLibraryA("xmllite.dll");
    CHECK(xl != NULL, "load xmllite.dll");
    if (!xl) return;

    typedef HRESULT (WINAPI *pCreateW)(REFIID, void **, IMalloc *);
    typedef HRESULT (WINAPI *pCreateR)(REFIID, void **, IMalloc *);
    typedef HRESULT (WINAPI *pCreateWO)(IUnknown *, IMalloc *, UINT, IXmlWriterOutput **);
    typedef HRESULT (WINAPI *pCreateRI)(IUnknown *, IMalloc *, UINT, BOOL, LPCWSTR, IXmlReaderInput **);
    pCreateW fW = (pCreateW)GetProcAddress(xl, "CreateXmlWriter");
    pCreateR fR = (pCreateR)GetProcAddress(xl, "CreateXmlReader");
    pCreateWO fWO = (pCreateWO)GetProcAddress(xl, "CreateXmlWriterOutputWithEncodingCodePage");
    pCreateRI fRI = (pCreateRI)GetProcAddress(xl, "CreateXmlReaderInputWithEncodingCodePage");
    CHECK(fW && fR && fWO && fRI, "xmllite exports");
    if (!fW || !fR || !fWO || !fRI) { FreeLibrary(xl); return; }

    IStream *stm = NULL;
    IXmlWriter *wtr = NULL;
    IXmlWriterOutput *wo = NULL;
    CHECK(CreateStreamOnHGlobal(NULL, TRUE, &stm) == S_OK && stm, "CreateStreamOnHGlobal");
    CHECK(fW(&IID_IXmlWriter, (void **)&wtr, NULL) == S_OK && wtr, "CreateXmlWriter");
    CHECK(fWO((IUnknown *)stm, NULL, 65001, &wo) == S_OK && wo, "CreateXmlWriterOutput");
    if (stm && wtr && wo) {
        CHECK(IXmlWriter_SetOutput(wtr, (IUnknown *)wo) == S_OK, "SetOutput");
        CHECK(IXmlWriter_WriteStartDocument(wtr, XmlStandalone_Omit) == S_OK, "WriteStartDocument");
        CHECK(IXmlWriter_WriteStartElement(wtr, NULL, L"ok", NULL) == S_OK, "WriteStartElement");
        CHECK(IXmlWriter_WriteAttributeString(wtr, NULL, L"k", NULL, L"v") == S_OK, "WriteAttributeString");
        CHECK(IXmlWriter_WriteEndElement(wtr) == S_OK, "WriteEndElement");
        CHECK(IXmlWriter_WriteEndDocument(wtr) == S_OK, "WriteEndDocument");
        CHECK(IXmlWriter_Flush(wtr) == S_OK, "Flush");
        CHECK(IXmlWriter_SetOutput(wtr, NULL) == S_OK, "SetOutput(NULL)");

        LARGE_INTEGER zero = { { 0, 0 } };
        IStream_Seek(stm, zero, STREAM_SEEK_SET, NULL);
        char xml[256] = { 0 };
        ULONG got = 0;
        CHECK(IStream_Read(stm, xml, sizeof(xml) - 1, &got) == S_OK && got > 0, "IStream_Read");
        CHECK(strstr(xml, "<ok k=\"v\"") != NULL, "xml content='%s'", xml);

        IStream_Seek(stm, zero, STREAM_SEEK_SET, NULL);
        IXmlReader *rdr = NULL;
        IXmlReaderInput *ri = NULL;
        CHECK(fR(&IID_IXmlReader, (void **)&rdr, NULL) == S_OK && rdr, "CreateXmlReader");
        CHECK(fRI((IUnknown *)stm, NULL, 65001, FALSE, NULL, &ri) == S_OK && ri, "CreateXmlReaderInput");
        if (rdr && ri) {
            CHECK(IXmlReader_SetInput(rdr, (IUnknown *)ri) == S_OK, "SetInput");
            XmlNodeType nt = XmlNodeType_None;
            BOOL found_el = FALSE, found_attr = FALSE;
            while (IXmlReader_Read(rdr, &nt) == S_OK) {
                if (nt == XmlNodeType_Element) {
                    LPCWSTR ln = NULL;
                    UINT ll = 0;
                    if (IXmlReader_GetLocalName(rdr, &ln, &ll) == S_OK && ln && wcscmp(ln, L"ok") == 0) {
                        found_el = TRUE;
                        if (IXmlReader_MoveToAttributeByName(rdr, L"k", NULL) == S_OK) {
                            LPCWSTR val = NULL;
                            UINT vl = 0;
                            if (IXmlReader_GetValue(rdr, &val, &vl) == S_OK && val && wcscmp(val, L"v") == 0)
                                found_attr = TRUE;
                        }
                    }
                }
            }
            CHECK(found_el && found_attr, "reader parsed <ok k=\"v\">");
            IXmlReader_SetInput(rdr, NULL);
        }
        if (ri) IUnknown_Release(ri);
        if (rdr) IXmlReader_Release(rdr);
    }
    if (wo) IUnknown_Release(wo);
    if (wtr) IXmlWriter_Release(wtr);
    if (stm) IStream_Release(stm);
    FreeLibrary(xl);
}

static HWND g_mw_hwnd;
static volatile LONG g_mw_stop, g_mw_sent;

static LRESULT CALLBACK mw_wndproc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_USER + 77) return 42;
    return DefWindowProcW(h, m, w, l);
}

static DWORD WINAPI mw_sender(void *p)
{
    (void)p;
    while (!g_mw_stop) {
        SendMessageW(g_mw_hwnd, WM_USER + 77, 0, 0);
        InterlockedIncrement(&g_mw_sent);
    }
    return 0;
}

static void test_mwmo_waitall_and_drain(void)
{
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = mw_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"WaveAOMwmoCls";
    RegisterClassW(&wc);
    g_mw_hwnd = CreateWindowW(wc.lpszClassName, L"", WS_OVERLAPPED, 0, 0, 16, 16, NULL, NULL, wc.hInstance, NULL);
    CHECK(g_mw_hwnd != NULL, "CreateWindowW");
    if (!g_mw_hwnd) return;

    /* Win11 MWMO_WAITALL: all threads signaled + empty queue MUST return WAIT_TIMEOUT */
    MSG msg;
    while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&msg);
    HANDLE ev = CreateEventW(NULL, TRUE, TRUE, NULL);
    DWORD r = MsgWaitForMultipleObjects(1, &ev, TRUE, 20, QS_ALLINPUT);
    CHECK(r == WAIT_TIMEOUT, "MWMO_WAITALL signaled handle + empty queue -> WAIT_TIMEOUT (got %lu)", r);
    PostMessageW(g_mw_hwnd, WM_NULL, 0, 0);
    r = MsgWaitForMultipleObjects(1, &ev, TRUE, 50, QS_ALLINPUT);
    CHECK(r == WAIT_OBJECT_0, "MWMO_WAITALL signaled handle + queued msg -> WAIT_OBJECT_0 (got %lu)", r);
    while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&msg);
    CloseHandle(ev);

    /* Repeated deadlock-free join loop with concurrent SendMessageW workers */
    for (int round = 0; round < 5; round++) {
        g_mw_stop = 0;
        g_mw_sent = 0;
        HANDLE th[4];
        for (int i = 0; i < 4; i++) th[i] = CreateThread(NULL, 0, mw_sender, NULL, 0, NULL);
        DWORD t0 = GetTickCount();
        while (GetTickCount() - t0 < 25) {
            while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&msg);
            MsgWaitForMultipleObjects(0, NULL, FALSE, 5, QS_ALLINPUT);
        }
        g_mw_stop = 1;
        HANDLE rem[4];
        int nrem = 4;
        memcpy(rem, th, sizeof(rem));
        DWORD join_t0 = GetTickCount();
        while (nrem > 0 && GetTickCount() - join_t0 < 2000) {
            while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&msg);
            DWORD w = MsgWaitForMultipleObjects((DWORD)nrem, rem, FALSE, 10, QS_ALLINPUT);
            if (w >= WAIT_OBJECT_0 && w < WAIT_OBJECT_0 + (DWORD)nrem) rem[w - WAIT_OBJECT_0] = rem[--nrem];
        }
        CHECK(nrem == 0 && g_mw_sent > 0, "round %d join nrem=%d sent=%ld", round, nrem, g_mw_sent);
        for (int i = 0; i < 4; i++) CloseHandle(th[i]);
        while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&msg);
    }

    DestroyWindow(g_mw_hwnd);
    UnregisterClassW(wc.lpszClassName, wc.hInstance);
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    test_logon_user_nt_authority();
    test_xmllite_writer_vtable_roundtrip();
    test_mwmo_waitall_and_drain();
    CoUninitialize();

    printf("test_wave_ao_sec_xml_sync_1439: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) printf("TEST_WAVE_AO_SEC_XML_SYNC_1439 OK\n");
    return g_fail ? 1 : 0;
}
