/* The program's memory is read once, and not while the runtime holds one of its locks.
 *
 * First half: a value changes between two reads. No second thread and no luck: a data breakpoint reports the n-th access
 * to the value, and its handler changes it there; n goes from the first access to the last. Every call may answer for
 * the value before or after, never for a mix of the two (rights from a descriptor nobody gave, a SID longer than its
 * bytes, an index checked and another one used, more bytes read than there are).
 * Second half: a pointer that cannot be used, at a point where the runtime held a lock: that ended the process. Now it is
 * an error or an access violation of the program, and the same function works afterwards (no lock is left behind).
 *
 *   test_locked_reads_1440.exe [part]   one part alone; "list" names them */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#define USE_STUBLESS_PROXY
#include <winsock2.h>
#include <windows.h>
#include <ws2spi.h>
#include <aclapi.h>
#include <authz.h>
#include <evntrace.h>
#include <evntcons.h>
#include <evntprov.h>
#include <wincrypt.h>
#include <dbghelp.h>
#include <fwpmu.h>
#include <shlobj.h>
#include <winspool.h>
#include <ole2.h>
#include <rpc.h>
#include <rpcproxy.h>
#include <svcguid.h>
#include <setjmp.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "crypt32_fixtures.h"

static int g_fails;
#define CHECK(c, ...) do { if (!(c)) { DWORD e_ = GetLastError(); g_fails++; if (g_fails <= 40) { printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf(" (error %lu)\n", e_); fflush(stdout); } } } while (0)
static void *fn(const char *dll, const char *name)
{
    void *p = (void *)GetProcAddress(LoadLibraryA(dll), name);
    CHECK(p, "%s!%s", dll, name);
    return p;
}

/* ------------------------------------------------------------------ the handler of both halves */
static struct { BYTE *at; int size; DWORD to; int left, hits, busy; } w;
static jmp_buf back; static volatile LONG armed; static DWORD main_thread;
static LONG CALLBACK veh(EXCEPTION_POINTERS *e)
{
    DWORD c = e->ExceptionRecord->ExceptionCode;
    if (GetCurrentThreadId() != main_thread) return EXCEPTION_CONTINUE_SEARCH;
    if (c == EXCEPTION_SINGLE_STEP && w.at) {
        if (w.busy) return EXCEPTION_CONTINUE_EXECUTION;   /* the store below */
        w.hits++;
        if (!w.left--) { w.busy = 1; memcpy(w.at, &w.to, w.size); w.busy = 0; }
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    if (c == EXCEPTION_ACCESS_VIOLATION && armed) { armed = 0; longjmp(back, 1); }
    return EXCEPTION_CONTINUE_SEARCH;
}
/* the call, left by an access violation: 1 */
#define LEFT(call) __extension__({ int left_ = 0; if (!setjmp(back)) { armed = 1; (void)(call); } else left_ = 1; armed = 0; left_; })
static void watch(void *at, int size, DWORD to, int n)   /* size bytes at `at` become `to` right after access n (0: the first) */
{
    CONTEXT c;
    memset(&c, 0, sizeof c);
    c.ContextFlags = CONTEXT_DEBUG_REGISTERS;
    w.at = at; w.size = size; w.to = to; w.left = n; w.hits = 0;
    c.Dr0 = (ULONG_PTR)at;
    c.Dr7 = 1 | 3 << 16 | (DWORD)(size - 1) << 18;   /* reads and writes */
    CHECK(SetThreadContext(GetCurrentThread(), &c), "SetThreadContext");
}
static int unwatch(void)   /* how often the value was accessed */
{
    CONTEXT c;
    memset(&c, 0, sizeof c);
    c.ContextFlags = CONTEXT_DEBUG_REGISTERS;
    CHECK(SetThreadContext(GetCurrentThread(), &c), "SetThreadContext");
    w.at = NULL;
    CHECK(w.hits, "the value was never read");
    return w.hits;
}
/* for (each access n of the value) { it is `from` again; the block runs } */
#define EACH(n, at, from) for (int n = 0, hits_ = 1; n < hits_ && n < 64 && (*(at) = (from), 1); n++)
#define DURING(n, at, to, stmt) do { watch(at, sizeof *(at), to, n); stmt; hits_ = unwatch(); } while (0)

/* ------------------------------------------------------------------ data */
static BYTE *tail(size_t n)   /* n bytes that end where their page ends; the next page cannot be touched */
{
    size_t whole = (n + 0xFFF) & ~(size_t)0xFFF;
    BYTE *p = (BYTE *)VirtualAlloc(NULL, whole + 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    DWORD old;
    VirtualProtect(p + whole, 0x1000, PAGE_NOACCESS, &old);
    return p + whole - n;
}
static BYTE *none;   /* a page that cannot be touched */
#define SID_BYTES(n) (8 + 4 * (DWORD)(n))
static BYTE *new_sid(BYTE count)   /* S-1-5-21-1001-..., with room for 15 parts whatever count says */
{
    BYTE *s = (BYTE *)calloc(1, SID_BYTES(15));
    s[0] = 1; s[1] = count; s[7] = 5;
    for (DWORD i = 0; i < 15; i++) { DWORD v = i ? 1000 + i : 21; memcpy(s + 8 + 4 * i, &v, 4); }
    return s;
}
static BYTE *put_ace(BYTE *a, BYTE type, WORD size, DWORD mask, const void *sid, DWORD sidlen)
{
    memset(a, 0, size);
    a[0] = type; memcpy(a + 2, &size, 2); memcpy(a + 4, &mask, 4); memcpy(a + 8, sid, sidlen);
    return a + size;
}

/* ================================================================== the value changes */

/* the callback of an ACE changes the ACE behind it: the rights are those of the descriptor that was given */
static BYTE *cb_deny; static void *cb_protect;
static BOOL CALLBACK cb_applies(AUTHZ_CLIENT_CONTEXT_HANDLE c, PACE_HEADER ace, PVOID args, PBOOL applies)
{
    (void)c; (void)args;
    DWORD old;
    CHECK(ace->AceType == ACCESS_ALLOWED_CALLBACK_ACE_TYPE && ace->AceSize == 8 + SID_BYTES(4) + 4 && !memcmp((BYTE *)ace + 8 + SID_BYTES(4), "data", 4), "the ACE of the callback");
    if (cb_deny) *cb_deny = ACCESS_ALLOWED_ACE_TYPE;
    if (cb_protect) VirtualProtect(cb_protect, 0x1000, PAGE_NOACCESS, &old);
    *applies = TRUE;
    return TRUE;
}
static void part_authz(void)
{
    BOOL (WINAPI *rm_new)(DWORD, PFN_AUTHZ_DYNAMIC_ACCESS_CHECK, PFN_AUTHZ_COMPUTE_DYNAMIC_GROUPS, PFN_AUTHZ_FREE_DYNAMIC_GROUPS, PCWSTR, PAUTHZ_RESOURCE_MANAGER_HANDLE) = fn("authz", "AuthzInitializeResourceManager");
    BOOL (WINAPI *ctx_new)(DWORD, PSID, AUTHZ_RESOURCE_MANAGER_HANDLE, PLARGE_INTEGER, LUID, PVOID, PAUTHZ_CLIENT_CONTEXT_HANDLE) = fn("authz", "AuthzInitializeContextFromSid");
    BOOL (WINAPI *check)(DWORD, AUTHZ_CLIENT_CONTEXT_HANDLE, PAUTHZ_ACCESS_REQUEST, AUTHZ_AUDIT_EVENT_HANDLE, PSECURITY_DESCRIPTOR, PSECURITY_DESCRIPTOR *, DWORD, PAUTHZ_ACCESS_REPLY, PAUTHZ_ACCESS_CHECK_RESULTS_HANDLE) = fn("authz", "AuthzAccessCheck");
    BOOL (WINAPI *ctx_free)(AUTHZ_CLIENT_CONTEXT_HANDLE) = fn("authz", "AuthzFreeContext");
    AUTHZ_RESOURCE_MANAGER_HANDLE rm = NULL;
    AUTHZ_CLIENT_CONTEXT_HANDLE ctx = NULL;
    const LUID id = { 1, 0 };
    BYTE *sid = new_sid(4);
    CHECK(rm_new(AUTHZ_RM_FLAG_NO_AUDIT, cb_applies, NULL, NULL, L"locked reads", &rm), "resource manager");
    CHECK(ctx_new(0, sid, rm, NULL, id, NULL, &ctx), "context");

    ACL *acl = (ACL *)calloc(1, 256);
    BYTE with_data[SID_BYTES(4) + 4];
    memcpy(with_data, sid, SID_BYTES(4)); memcpy(with_data + SID_BYTES(4), "data", 4);
    BYTE *a = (BYTE *)(acl + 1);
    a = put_ace(a, ACCESS_ALLOWED_CALLBACK_ACE_TYPE, 8 + sizeof with_data, 1, with_data, sizeof with_data);
    cb_deny = a;
    a = put_ace(a, ACCESS_DENIED_ACE_TYPE, 8 + SID_BYTES(4), 2, sid, SID_BYTES(4));
    acl->AclRevision = 2; acl->AclSize = (WORD)(a - (BYTE *)acl); acl->AceCount = 2;
    SECURITY_DESCRIPTOR sd;
    InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION);
    SetSecurityDescriptorDacl(&sd, TRUE, acl, FALSE);
    AUTHZ_ACCESS_REQUEST rq = { 3, NULL, NULL, 0, NULL };
    DWORD granted = 99, err = 99;
    AUTHZ_ACCESS_REPLY rp = { 1, &granted, NULL, &err };
    CHECK(check(0, ctx, &rq, NULL, &sd, NULL, 0, &rp, NULL) && err == ERROR_ACCESS_DENIED && granted == 0, "a denied right was granted: error %lu, granted %lx", err, granted);
    cb_deny = NULL;
    CHECK(check(0, ctx, &rq, NULL, &sd, NULL, 0, &rp, NULL) && err == 0 && granted == 3, "the changed descriptor: error %lu, granted %lx", err, granted);

    /* the page of the result handle goes away in the callback: written with the lock held, that ended the process */
    AUTHZ_ACCESS_CHECK_RESULTS_HANDLE *res = VirtualAlloc(NULL, 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    cb_protect = res;
    (void)LEFT(check(0, ctx, &rq, NULL, &sd, NULL, 0, &rp, res));
    cb_protect = NULL;
    CHECK(check(0, ctx, &rq, NULL, &sd, NULL, 0, &rp, NULL) && err == 0 && granted == 3, "after a result handle that went away");
    ctx_free(ctx);

    /* the number of parts of the user's SID: the context is one of the two users */
    BYTE *user = new_sid(4);
    EACH(n, &user[1], 4) {
        BOOL ok = FALSE;
        ctx = NULL;
        DURING(n, &user[1], 6, ok = ctx_new(0, user, rm, NULL, id, NULL, &ctx));
        CHECK(ok && ctx, "context, access %d", n);
        int is = 0;
        for (BYTE k = 4; k <= 6; k += 2) {
            BYTE *who = new_sid(k);
            put_ace((BYTE *)(acl + 1), ACCESS_ALLOWED_ACE_TYPE, (WORD)(8 + SID_BYTES(k)), 3, who, SID_BYTES(k));
            acl->AclSize = (WORD)(8 + 8 + SID_BYTES(k)); acl->AceCount = 1;
            granted = 0;
            if (check(0, ctx, &rq, NULL, &sd, NULL, 0, &rp, NULL) && granted == 3) is++;
            free(who);
        }
        CHECK(is == 1, "access %d: the context is %d of the two users", n, is);
        ctx_free(ctx);
    }
}

static void part_etw(void)
{
    ULONG (WINAPI *control)(LPGUID, ULONG, PSID, ULONG, BOOLEAN) = fn("advapi32", "EventAccessControl");
    ULONG (WINAPI *query)(LPGUID, PSECURITY_DESCRIPTOR, PULONG) = fn("advapi32", "EventAccessQuery");
    GUID g = { 0x14400001, 1, 2, { 3 } };
    BYTE *sid = new_sid(4), sd[1024];
    EACH(n, &sid[1], 4) {
        ULONG r = 0, len = sizeof sd;
        DURING(n, &sid[1], 15, r = control(&g, 0 /* EventSecuritySetDACL */, sid, 1, TRUE));
        BOOL present = FALSE, dfl; ACL *acl = NULL; ACCESS_ALLOWED_ACE *ace = NULL;
        CHECK(!r && !query(&g, sd, &len) && GetSecurityDescriptorDacl(sd, &present, &acl, &dfl) && present && GetAce(acl, 0, (void **)&ace), "access %d: %lu", n, r);
        if (!ace) continue;
        const BYTE *s = (const BYTE *)&ace->SidStart;
        CHECK((s[1] == 4 || s[1] == 15) && ace->Header.AceSize == 8 + SID_BYTES(s[1]), "access %d: a SID of %d parts in an ACE of %d bytes", n, s[1], ace->Header.AceSize);
    }
}

static void part_sam(void)
{
    typedef struct { USHORT len, max; WCHAR *s; } US;
    typedef struct { ULONG rid; US name; } RID;
    LONG (WINAPI *connect)(void *, HANDLE *, DWORD, void *) = fn("samlib", "SamConnect");
    LONG (WINAPI *domains)(HANDLE, ULONG *, void **, ULONG, ULONG *) = fn("samlib", "SamEnumerateDomainsInSamServer");
    LONG (WINAPI *lookup)(HANDLE, US *, void **) = fn("samlib", "SamLookupDomainInSamServer");
    LONG (WINAPI *open)(HANDLE, DWORD, void *, HANDLE *) = fn("samlib", "SamOpenDomain");
    LONG (WINAPI *alias_new)(HANDLE, US *, DWORD, HANDLE *, ULONG *) = fn("samlib", "SamCreateAliasInDomain");
    LONG (WINAPI *add)(HANDLE, void *) = fn("samlib", "SamAddMemberToAlias");
    LONG (WINAPI *rem)(HANDLE, void *) = fn("samlib", "SamRemoveMemberFromAlias");
    LONG (WINAPI *del)(HANDLE) = fn("samlib", "SamDeleteAlias");
    HANDLE srv = NULL, dom = NULL, alias = NULL;
    ULONG at = 0, count = 0, rid = 0; void *list = NULL, *dsid = NULL;
    CHECK(!connect(NULL, &srv, 0x000F003F, NULL) && !domains(srv, &at, &list, ~0u, &count) && count, "server");
    CHECK(!lookup(srv, &((RID *)list)->name, &dsid) && !open(srv, 0x000F07FF, dsid, &dom), "domain");
    US name = { 20, 22, (WCHAR *)L"LockedRead" };
    CHECK(!alias_new(dom, &name, 0x000F001F, &alias, &rid), "alias");
    BYTE *sid = new_sid(4), *small = new_sid(4), *big = new_sid(6);
    EACH(n, &sid[1], 4) {
        LONG r = 0;
        DURING(n, &sid[1], 6, r = add(alias, sid));
        CHECK(!r, "access %d: add %lx", n, r);
        int is = !rem(alias, small) + !rem(alias, big);
        CHECK(is == 1, "access %d: the member is %d of the two SIDs", n, is);
    }
    del(alias);
}

static void part_boundary(void)   /* the SID of a boundary descriptor: who has one of the two opens the namespace */
{
    BYTE *sid = new_sid(4), *user = new_sid(0);
    HANDLE t; DWORD l; BYTE tu[128];
    OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &t);
    GetTokenInformation(t, TokenUser, tu, sizeof tu, &l);
    CloseHandle(t); free(user);
    user = ((TOKEN_USER *)tu)->User.Sid;   /* a boundary one is a member of; one part less is another SID */
    const BYTE all = user[1];
    memcpy(sid, user, SID_BYTES(all));
    EACH(n, &sid[1], all) {
        HANDLE bd = CreateBoundaryDescriptorW(L"locked reads", 0), ns = NULL;
        BOOL ok = FALSE;
        DURING(n, &sid[1], all - 1, ok = AddSIDToBoundaryDescriptor(&bd, sid));
        CHECK(ok, "access %d: AddSIDToBoundaryDescriptor", n);
        ns = CreatePrivateNamespaceW(NULL, bd, L"lr1440");
        const DWORD e = GetLastError();
        int is = 0;
        for (BYTE k = all - 1; k <= all; k++) {
            BYTE clean[SID_BYTES(15)];
            memcpy(clean, user, SID_BYTES(all)); clean[1] = k;
            HANDLE b2 = CreateBoundaryDescriptorW(L"locked reads", 0), o;
            AddSIDToBoundaryDescriptor(&b2, clean);
            if ((o = OpenPrivateNamespaceW(b2, L"lr1440b"))) { is++; ClosePrivateNamespace(o, 0); }
            DeleteBoundaryDescriptor(b2);
        }
        CHECK(ns ? is == 1 : e == ERROR_ACCESS_DENIED, "access %d: the boundary is %d of the two (namespace %p, error %lu)", n, is, ns, e);
        if (ns) ClosePrivateNamespace(ns, PRIVATE_NAMESPACE_FLAG_DESTROY);
        DeleteBoundaryDescriptor(bd);
    }
}

static void part_acl(void)   /* AclSize grows past what can be read: refused as unreadable or nothing found, never read */
{
    void *(WINAPI *find)(const ACL *, BYTE, ULONG *) = fn("ntdll", "RtlFindAceByType");
    LONG (WINAPI *size)(const ACL *, ULONG *) = fn("ntdll", "RtlGetAcesBufferSize");
    BYTE *sid = new_sid(1);
    ACL *acl = (ACL *)tail(8 + 8 + SID_BYTES(1));
    acl->AclRevision = 2; acl->Sbz1 = 0; acl->AceCount = 2; acl->Sbz2 = 0;
    put_ace((BYTE *)(acl + 1), 0, 8 + SID_BYTES(1), 1, sid, SID_BYTES(1));
    EACH(n, &acl->AclSize, 28) {
        void *p = NULL; int left = 0;
        DURING(n, &acl->AclSize, 4096, left = LEFT(p = find(acl, 0x13, NULL)));
        CHECK(!left && !p, "RtlFindAceByType, access %d: %s", n, left ? "read behind the end" : "found");
    }
    EACH(n, &acl->AclSize, 28) {
        ULONG got = 7; LONG r = 0; int left = 0;
        DURING(n, &acl->AclSize, 4096, left = LEFT(r = size(acl, &got)));
        CHECK(!left && r && !got, "RtlGetAcesBufferSize, access %d: %s", n, left ? "read behind the end" : "a size");
    }
}

/* the index that was checked is the index that is used: with another one an element far behind the list was written */
static BYTE cms[16384]; static DWORD cms_len;
static HCRYPTMSG decoded(const BYTE *b, DWORD l)
{
    HCRYPTMSG m = CryptMsgOpenToDecode(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, 0, 0, 0, NULL, NULL);
    CHECK(m && CryptMsgUpdate(m, b, l, TRUE), "the message");
    return m;
}
static DWORD unauth(HCRYPTMSG m)   /* the attributes of the signer in the message as it is encoded now */
{
    static BYTE b[16384]; DWORD l = sizeof b;
    CHECK(CryptMsgGetParam(m, CMSG_ENCODED_MESSAGE, 0, b, &l), "CMSG_ENCODED_MESSAGE");
    m = decoded(b, l); l = sizeof b;
    const DWORD n = CryptMsgGetParam(m, CMSG_SIGNER_UNAUTH_ATTR_PARAM, 0, b, &l) ? ((CRYPT_ATTRIBUTES *)b)->cAttr : 0;
    CryptMsgClose(m);
    return n;
}
static PCCERT_CONTEXT leaf;   /* its signer */
static HCRYPTMSG signed_message(void)
{
    if (!cms_len) {
        CRYPT_DATA_BLOB pfx = { sizeof fx_leaf_pfx, (BYTE *)fx_leaf_pfx };
        HCERTSTORE s = PFXImportCertStore(&pfx, L"titania", 0);
        CRYPT_SIGN_MESSAGE_PARA sp;
        memset(&sp, 0, sizeof sp);
        sp.cbSize = sizeof sp; sp.dwMsgEncodingType = X509_ASN_ENCODING | PKCS_7_ASN_ENCODING;
        sp.pSigningCert = CertFindCertificateInStore(s, X509_ASN_ENCODING, 0, CERT_FIND_HAS_PRIVATE_KEY, NULL, NULL);
        sp.HashAlgorithm.pszObjId = (LPSTR)szOID_NIST_sha256;
        sp.cMsgCert = 1; sp.rgpMsgCert = &sp.pSigningCert;
        leaf = sp.pSigningCert;
        const BYTE *data = (const BYTE *)"locked"; DWORD n = 6;
        cms_len = sizeof cms;
        CHECK(CryptSignMessage(&sp, FALSE, 1, &data, &n, cms, &cms_len), "CryptSignMessage");
    }
    return decoded(cms, cms_len);
}
static void part_cmsg(void)
{
    BYTE attr[] = { 0x30, 0x0a, 0x06, 0x03, 0x2a, 0x03, 0x04, 0x31, 0x03, 0x04, 0x01, 0x05 };
    CMSG_CTRL_ADD_SIGNER_UNAUTH_ATTR_PARA add = { sizeof add, 0, { sizeof attr, attr } };
    CMSG_CTRL_DEL_SIGNER_UNAUTH_ATTR_PARA del = { sizeof del, 0, 0 };
    DWORD i;
#define TRY(what, ctrl, para, at, before) EACH(n, at, 0) { \
        HCRYPTMSG m = signed_message(); BOOL ok = FALSE; \
        if (before) CHECK(CryptMsgControl(m, 0, CMSG_CTRL_ADD_SIGNER_UNAUTH_ATTR, &add), "attribute"); \
        DURING(n, at, 0x100000, ok = CryptMsgControl(m, 0, ctrl, para)); \
        const DWORD e = GetLastError(), have = unauth(m); \
        CHECK(ok ? have == !(before) : e == (DWORD)CRYPT_E_INVALID_INDEX && have == (before), what ", access %d: %d, %lu attributes", n, ok, have); \
        CryptMsgClose(m); }
    TRY("add an attribute, signer", CMSG_CTRL_ADD_SIGNER_UNAUTH_ATTR, &add, &add.dwSignerIndex, 0)
    add.dwSignerIndex = 0;
    TRY("delete an attribute, signer", CMSG_CTRL_DEL_SIGNER_UNAUTH_ATTR, &del, &del.dwSignerIndex, 1)
    del.dwSignerIndex = 0;
    TRY("delete an attribute, its index", CMSG_CTRL_DEL_SIGNER_UNAUTH_ATTR, &del, &del.dwUnauthAttrIndex, 1)
#undef TRY
    static const int ctrl[] = { CMSG_CTRL_DEL_SIGNER, CMSG_CTRL_DEL_CERT };
    static const DWORD left[] = { CMSG_SIGNER_COUNT_PARAM, CMSG_CERT_COUNT_PARAM };
    for (int k = 0; k < 2; k++) EACH(n, &i, 0) {
        HCRYPTMSG m = signed_message(); BOOL ok = FALSE; DWORD have = 9, l = 4;
        DURING(n, &i, 0x100000, ok = CryptMsgControl(m, 0, ctrl[k], &i));
        CHECK(CryptMsgGetParam(m, left[k], 0, &have, &l) && have == !ok, "control %d, access %d: %d, %lu left", ctrl[k], n, ok, have);
        CryptMsgClose(m);
    }
    /* the size of the encrypted key that the program hands over */
    static BYTE env[4096]; DWORD env_len = sizeof env;
    CRYPT_ENCRYPT_MESSAGE_PARA ep = { sizeof ep, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING };
    ep.ContentEncryptionAlgorithm.pszObjId = (LPSTR)szOID_NIST_AES256_CBC;
    CHECK(CryptEncryptMessage(&ep, 1, &leaf, (const BYTE *)"locked", 6, env, &env_len), "CryptEncryptMessage");
    CMSG_KEY_TRANS_RECIPIENT_INFO kt; memset(&kt, 0, sizeof kt);
    kt.KeyEncryptionAlgorithm.pszObjId = (LPSTR)szOID_RSA_RSA; kt.EncryptedKey.pbData = tail(256);
    CMSG_CTRL_KEY_TRANS_DECRYPT_PARA dec; memset(&dec, 0, sizeof dec);
    dec.cbSize = sizeof dec; dec.dwKeySpec = AT_KEYEXCHANGE; dec.pKeyTrans = &kt;
    HCRYPTPROV prov = 0;
    CHECK(CryptAcquireContextW(&prov, NULL, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT), "CryptAcquireContext");
    dec.hCryptProv = prov;
    EACH(n, &kt.EncryptedKey.cbData, 256) {
        HCRYPTMSG m = decoded(env, env_len); BOOL ok = TRUE; int left = 0;
        DURING(n, &kt.EncryptedKey.cbData, 0x100000, left = LEFT(ok = CryptMsgControl(m, 0, CMSG_CTRL_KEY_TRANS_DECRYPT, &dec)));
        CHECK(!left && !ok, "decrypt, access %d: %s", n, left ? "read behind the end" : "a key of zeros was taken");
        CryptMsgClose(m);
    }
    CryptReleaseContext(prov, 0);
    /* the signer to verify (last: a wrong one ended the process) */
    CMSG_CTRL_VERIFY_SIGNATURE_EX_PARA ver; memset(&ver, 0, sizeof ver);
    ver.cbSize = sizeof ver; ver.dwSignerType = CMSG_VERIFY_SIGNER_CERT; ver.pvSigner = (void *)leaf;
    EACH(n, &ver.dwSignerIndex, 0) {
        HCRYPTMSG m = signed_message(); BOOL ok = FALSE;
        DURING(n, &ver.dwSignerIndex, 0x100000, ok = CryptMsgControl(m, 0, CMSG_CTRL_VERIFY_SIGNATURE_EX, &ver));
        CHECK(ok || GetLastError() == (DWORD)CRYPT_E_SIGNER_NOT_FOUND, "verify, access %d: %d", n, ok);
        CryptMsgClose(m);
    }
}

static void part_nsi(void)   /* the length of the descriptor grows past what can be read */
{
    static const struct { USHORT len; ULONG type; GUID g; } ndis = { 24, 1, { 0xeb004a11, 0x9b1a, 0x11d4, { 0x91, 0x23, 0x00, 0x50, 0x04, 0x77, 0x59, 0xbc } } };
    struct { void *u[2]; const void *module; UINT_PTR table; DWORD info, len; void *sd; } p = { { 0 }, &ndis, 0, DACL_SECURITY_INFORMATION, 20, tail(20) };
    DWORD (WINAPI *set)(void *) = fn("nsi", "NsiSetObjectSecurity");
    memset(p.sd, 0, 20); ((BYTE *)p.sd)[0] = 1; ((BYTE *)p.sd)[3] = 0x80;
    EACH(n, &p.len, 20) {
        DWORD r = 0; int left = 0;
        DURING(n, &p.len, 0x8000, left = LEFT(r = set(&p)));
        CHECK(!left && (!r || r == ERROR_INVALID_PARAMETER), "access %d: %s %lu", n, left ? "read behind the end" : "", r);
    }
}

static void part_fwpm(void)   /* a size or a count above the limit is refused, and never used after another one passed */
{
    DWORD (WINAPI *open)(const WCHAR *, UINT32, void *, const void *, HANDLE *) = fn("fwpuclnt", "FwpmEngineOpen0");
    DWORD (WINAPI *close)(HANDLE) = fn("fwpuclnt", "FwpmEngineClose0");
    DWORD (WINAPI *provider)(HANDLE, const FWPM_PROVIDER0 *, void *) = fn("fwpuclnt", "FwpmProviderAdd0");
    DWORD (WINAPI *sublayer)(HANDLE, const FWPM_SUBLAYER0 *, void *) = fn("fwpuclnt", "FwpmSubLayerAdd0");
    DWORD (WINAPI *callout)(HANDLE, const FWPM_CALLOUT0 *, void *, UINT32 *) = fn("fwpuclnt", "FwpmCalloutAdd0");
    DWORD (WINAPI *filter)(HANDLE, const FWPM_FILTER0 *, void *, UINT64 *) = fn("fwpuclnt", "FwpmFilterAdd0");
    static const GUID layer = { 0xc38d57d1, 0x05a7, 0x4c33, { 0x90, 0x4f, 0x7f, 0xbc, 0xee, 0xe6, 0x0e, 0x82 } };   /* ALE_AUTH_CONNECT_V4 */
    static const GUID port = { 0xc35a604d, 0xd22b, 0x4e1a, { 0x91, 0xb4, 0x68, 0xf6, 0x74, 0xee, 0x67, 0x4b } };    /* IP_REMOTE_PORT */
    HANDLE e = NULL;
    CHECK(!open(NULL, RPC_C_AUTHN_WINNT, NULL, NULL, &e), "engine");
    FWPM_DISPLAY_DATA0 name = { (WCHAR *)L"locked reads", NULL };
    FWP_BYTE_BLOB data = { 4, tail(4) };
    GUID key = { 0x14400002, 1, 2, { 3 } };
    FWPM_PROVIDER0 p; FWPM_SUBLAYER0 s; FWPM_CALLOUT0 c; FWPM_FILTER0 f;
    memset(&p, 0, sizeof p); memset(&s, 0, sizeof s); memset(&c, 0, sizeof c); memset(&f, 0, sizeof f);
    p.displayData = s.displayData = c.displayData = f.displayData = name;
    p.providerData = s.providerData = c.providerData = f.providerData = data;
    c.applicableLayer = f.layerKey = layer; f.action.type = FWP_ACTION_PERMIT;
#define TRY(what, call, at, from, to) EACH(n, at, from) { \
        DWORD r = 0; int left = 0; key.Data1++; \
        p.providerKey = s.subLayerKey = c.calloutKey = f.filterKey = key; \
        DURING(n, at, to, left = LEFT(r = call)); \
        CHECK(!left && (!r || r == (DWORD)FWP_E_INVALID_PARAMETER), what ", access %d: %s %lx", n, left ? "read behind the end" : "", r); }
    TRY("provider", provider(e, &p, NULL), &p.providerData.size, 4, 0x70000000)
    TRY("sublayer", sublayer(e, &s, NULL), &s.providerData.size, 4, 0x70000000)
    TRY("callout", callout(e, &c, NULL, NULL), &c.providerData.size, 4, 0x70000000)
    TRY("filter", filter(e, &f, NULL, NULL), &f.providerData.size, 4, 0x70000000)
    f.providerData.size = 0;
    FWPM_FILTER_CONDITION0 *fc = (FWPM_FILTER_CONDITION0 *)tail(sizeof *fc);
    fc->fieldKey = port; fc->matchType = FWP_MATCH_EQUAL; fc->conditionValue.type = FWP_UINT16; fc->conditionValue.uint16 = 1440;
    f.filterCondition = fc;
    TRY("conditions", filter(e, &f, NULL, NULL), &f.numFilterConditions, 1, 65537)
#undef TRY
    close(e);
}

/* ================================================================== a pointer that cannot be used, under a lock */

static void part_lookup(void)
{
    WSADATA wd; WSAStartup(0x202, &wd);
    GUID host = SVCID_INET_HOSTADDRBYNAME;
    WSAQUERYSETW q; memset(&q, 0, sizeof q);
    q.dwSize = sizeof q; q.lpszServiceInstanceName = (LPWSTR)L"localhost"; q.lpServiceClassId = &host; q.dwNameSpace = NS_DNS;
    HANDLE h = NULL;
    CHECK(!WSALookupServiceBeginW(&q, LUP_RETURN_NAME | LUP_RETURN_ADDR, &h), "begin");
    static char buf[4096]; DWORD len = sizeof buf; INT r = 0; int left;
    left = LEFT(r = WSALookupServiceNextW(h, 0, (DWORD *)none, (WSAQUERYSETW *)buf));
    CHECK(left || (r == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT), "a bad length: %d", r);
    left = LEFT(r = WSALookupServiceNextW(h, 0, &len, (WSAQUERYSETW *)none));
    CHECK(left || (r == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT), "a bad buffer: %d", r);
    left = LEFT(r = WSALookupServiceNextA(h, 0, &len, (WSAQUERYSETA *)none));
    CHECK(left || (r == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT), "a bad buffer: %d", r);
    len = 8;
    CHECK(WSALookupServiceNextW(h, 0, &len, (WSAQUERYSETW *)buf) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT && len > sizeof q && len < sizeof buf, "a short buffer: %lu", len);
    /* the result was not used up: it comes into a buffer of just that length */
    WSAQUERYSETW *out = (WSAQUERYSETW *)tail((len + 7) & ~7u);
    DWORD *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE), old;   /* a length that is only read may be read-only */
    *ro = len; VirtualProtect(ro, 4096, PAGE_READONLY, &old);
    CHECK(!WSALookupServiceNextW(h, 0, ro, out) && out->lpszServiceInstanceName && out->dwNumberOfCsAddrs, "the result after them");
    len = sizeof buf;
    CHECK(WSALookupServiceNextW(h, 0, &len, (WSAQUERYSETW *)buf) == SOCKET_ERROR && WSAGetLastError() == WSA_E_NO_MORE, "one result");
    CHECK(!WSALookupServiceEnd(h), "end");
}

__declspec(dllexport) int locked_reads_symbol(int x) { return x + 1440; }
static void part_symbols(void)
{
    BOOL (WINAPI *init)(HANDLE, PCSTR, BOOL) = fn("dbghelp", "SymInitialize");
    BOOL (WINAPI *addr)(HANDLE, DWORD64, PDWORD64, SYMBOL_INFO *) = fn("dbghelp", "SymFromAddr");
    BOOL (WINAPI *addrw)(HANDLE, DWORD64, PDWORD64, SYMBOL_INFOW *) = fn("dbghelp", "SymFromAddrW");
    BOOL (WINAPI *index)(HANDLE, ULONG64, DWORD, SYMBOL_INFO *) = fn("dbghelp", "SymFromIndex");
    BOOL (WINAPI *indexw)(HANDLE, ULONG64, DWORD, SYMBOL_INFOW *) = fn("dbghelp", "SymFromIndexW");
    HANDLE p = GetCurrentProcess();
    CHECK(init(p, NULL, TRUE), "SymInitialize");
    union { SYMBOL_INFO a; SYMBOL_INFOW w; char room[512]; } s;
    const char *name = s.room + offsetof(SYMBOL_INFO, Name);
    memset(&s, 0, sizeof s); s.a.SizeOfStruct = sizeof s.a; s.a.MaxNameLen = 100;
    DWORD64 disp = 9; const DWORD64 at = (ULONG_PTR)locked_reads_symbol;
    CHECK(addr(p, at, &disp, &s.a) && !disp && !strcmp(name, "locked_reads_symbol"), "SymFromAddr: %s + %lld", name, (long long)disp);
    const DWORD i = s.a.info; const DWORD64 base = s.a.ModBase;
    CHECK(LEFT(addr(p, at, (DWORD64 *)none, &s.a)), "SymFromAddr, a bad displacement");
    CHECK(LEFT(addrw(p, at, (DWORD64 *)none, &s.w)), "SymFromAddrW, a bad displacement");
    CHECK(LEFT(index(p, base, i, (SYMBOL_INFO *)none)), "SymFromIndex, a bad buffer");
    CHECK(LEFT(indexw(p, base, i, (SYMBOL_INFOW *)none)), "SymFromIndexW, a bad buffer");
    BOOL (WINAPI *from)(HANDLE, PCSTR, SYMBOL_INFO *) = fn("dbghelp", "SymFromName");
    BOOL (WINAPI *get64)(HANDLE, PCSTR, IMAGEHLP_SYMBOL64 *) = fn("dbghelp", "SymGetSymFromName64");
    BOOL (WINAPI *get)(HANDLE, PCSTR, void *) = fn("dbghelp", "SymGetSymFromName");
    CHECK(LEFT(from(p, (PCSTR)none, &s.a)), "SymFromName, a bad name");
    union { IMAGEHLP_SYMBOL64 s; char room[256]; } g; memset(&g, 0, sizeof g);   /* larger than an IMAGEHLP_SYMBOL */
    g.s.SizeOfStruct = sizeof g.s;
    CHECK(LEFT(get64(p, (PCSTR)none, &g.s)), "SymGetSymFromName64, a bad name");
    CHECK(LEFT(get(p, (PCSTR)none, &g)), "SymGetSymFromName, a bad name");
    /* a name that is longer than the buffer it says it has */
    SYMBOL_INFO *cut = (SYMBOL_INFO *)tail((offsetof(SYMBOL_INFO, Name) + 8 + 7) & ~7u);
    memset(cut, 0, offsetof(SYMBOL_INFO, Name)); cut->SizeOfStruct = sizeof *cut; cut->MaxNameLen = 100;
    CHECK(LEFT(addr(p, at, &disp, cut)), "SymFromAddr, a short name buffer");
    memset(&s, 0, sizeof s); s.a.SizeOfStruct = sizeof s.a; s.a.MaxNameLen = 100;
    CHECK(index(p, base, i, &s.a) && !strcmp(name, "locked_reads_symbol") && s.a.Address == at, "SymFromIndex after them");
}

static void part_trace(void)
{
    struct { EVENT_TRACE_PROPERTIES p; WCHAR name[64]; } pr;
    memset(&pr, 0, sizeof pr);
    pr.p.Wnode.BufferSize = sizeof pr; pr.p.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
    pr.p.LogFileMode = EVENT_TRACE_REAL_TIME_MODE; pr.p.LoggerNameOffset = sizeof pr.p;
    TRACEHANDLE h = 0; const GUID g = { 0x14400003, 1, 2, { 3 } };
    ULONG r = StartTraceW(&h, L"LockedReads1440", &pr.p);
    CHECK(!r && h, "StartTrace %lu", r);
    CHECK(LEFT(EnableTrace(TRUE, 0, 0, (const GUID *)none, h)), "EnableTrace, a bad GUID");
    CHECK(LEFT(EnableTraceEx2(h, (const GUID *)none, EVENT_CONTROL_CODE_ENABLE_PROVIDER, 4, 0, 0, 0, NULL)), "EnableTraceEx2, a bad GUID");
    CHECK(!EnableTraceEx2(h, &g, EVENT_CONTROL_CODE_ENABLE_PROVIDER, 4, 0, 0, 0, NULL), "EnableTraceEx2 after them");
    CHECK(!StopTraceW(h, NULL, &pr.p), "StopTrace");
}

static void part_binding(void)
{
    RPC_BINDING_HANDLE b = NULL;
    CHECK(!RpcBindingFromStringBindingA((RPC_CSTR)"ncalrpc:", &b), "binding");
    CHECK(LEFT(RpcEpResolveBinding(b, (RPC_IF_HANDLE)none)), "a bad interface");
    RPC_PROTSEQ_ENDPOINT pe = { (unsigned char *)none, (unsigned char *)"x" };
    RPC_CLIENT_INTERFACE itf;
    memset(&itf, 0, sizeof itf);
    itf.Length = sizeof itf; itf.InterfaceId.SyntaxGUID.Data1 = 0x14400004; itf.InterfaceId.SyntaxVersion.MajorVersion = 1;
    itf.RpcProtseqEndpointCount = 1; itf.RpcProtseqEndpoint = &pe;
    CHECK(LEFT(RpcEpResolveBinding(b, &itf)), "a bad protocol sequence in the interface");
    pe.RpcProtocolSequence = (unsigned char *)"ncacn_np";
    CHECK(RpcEpResolveBinding(b, &itf) == EPT_S_NOT_REGISTERED, "nobody there");
    pe.RpcProtocolSequence = (unsigned char *)"ncalrpc"; pe.Endpoint = (unsigned char *)"LockedReads";
    CHECK(!RpcEpResolveBinding(b, &itf), "the endpoint of the interface");
    RPC_CSTR s = NULL;
    CHECK(!RpcBindingToStringBindingA(b, &s) && s && strstr((char *)s, "LockedReads"), "binding: %s", s ? (char *)s : "");
    RpcStringFreeA(&s);
    CHECK(!RpcEpResolveBinding(b, (RPC_IF_HANDLE)none), "it has an endpoint: the interface is not read");
    RpcBindingFree(&b);
}

static const IID IID_Mine = { 0x14400005, 1, 2, { 3 } };
static CStdPSFactoryBuffer factory;
static int __stdcall mine(const IID *iid, int *index) { *index = 0; return IsEqualIID(iid, &IID_Mine); }
static void part_factory(void)
{
    HRESULT (WINAPI *get)(REFCLSID, REFIID, void **, const ProxyFileInfo **, const CLSID *, CStdPSFactoryBuffer *) = fn("rpcrt4", "NdrDllGetClassObject");
    static const PRPC_STUB_FUNCTION table[] = { NULL };
    static CInterfaceStubVtbl stub = { { &IID_Mine, NULL, 4, (const PRPC_STUB_FUNCTION *)table }, { 0 } };
    static struct { const void *info; const IID *iid; void *m[4]; } proxy = { NULL, &IID_Mine, { NULL, NULL, NULL, (void *)(LONG_PTR)-1 } };
    static const void *proxies[2] = { &proxy }, *stubs[2] = { &stub }, *names[2] = { "IMine" };
    const ProxyFileInfo info = { (const PCInterfaceProxyVtblList *)proxies, (const PCInterfaceStubVtblList *)stubs, (const PCInterfaceName *)names, NULL, mine, 1, 2, NULL, 0, 0, 0 };
    ProxyFileInfo bad = info;
    const ProxyFileInfo *good[] = { &info, NULL }, *second[] = { &info, (const ProxyFileInfo *)none, NULL }, *deep[] = { &bad, NULL };
    void *o = NULL;
    CHECK(LEFT(get(&IID_Mine, &IID_IPSFactoryBuffer, &o, (const ProxyFileInfo **)none, NULL, &factory)) && !factory.lpVtbl, "a bad list");
    CHECK(LEFT(get(&IID_Mine, &IID_IPSFactoryBuffer, &o, second, NULL, &factory)) && !factory.lpVtbl, "a bad entry");
    bad.pStubVtblList = (const PCInterfaceStubVtblList *)none;
    CHECK(LEFT(get(&IID_Mine, &IID_IPSFactoryBuffer, &o, deep, NULL, &factory)) && !factory.lpVtbl, "a bad list of stubs");
    const void *one[2] = { none };
    bad.pStubVtblList = (const PCInterfaceStubVtblList *)one;
    CHECK(LEFT(get(&IID_Mine, &IID_IPSFactoryBuffer, &o, deep, NULL, &factory)) && !factory.lpVtbl, "a bad stub");
    bad.pStubVtblList = info.pStubVtblList; bad.pProxyVtblList = (const PCInterfaceProxyVtblList *)one;
    CHECK(LEFT(get(&IID_Mine, &IID_IPSFactoryBuffer, &o, deep, NULL, &factory)) && !factory.lpVtbl, "a bad proxy");
    CHECK(!get(&IID_Mine, &IID_IPSFactoryBuffer, &o, good, NULL, &factory) && o == &factory && factory.lpVtbl, "after them");
    for (int k = 0; k < 4; k++) CHECK(proxy.m[k] && proxy.m[k] != (void *)(LONG_PTR)-1, "method %d of the proxy is filled in", k);
    CHECK(stub.Vtbl.QueryInterface && stub.Vtbl.AddRef && stub.Vtbl.Connect && stub.Vtbl.Invoke, "the stub is filled in");
}

static void part_link(void)
{
    CoInitialize(NULL);
    IShellLinkA *a = NULL; IPersistFile *f = NULL; char args[32] = "";
    CHECK(!CoCreateInstance(&CLSID_ShellLink, NULL, CLSCTX_INPROC_SERVER, &IID_IShellLinkA, (void **)&a), "link");
    CHECK(!IShellLinkA_SetArguments(a, "/locked /reads"), "SetArguments");
    CHECK(LEFT(IShellLinkA_GetArguments(a, (char *)none, 32)), "GetArguments, a bad buffer");
    CHECK(!IShellLinkA_GetArguments(a, args, sizeof args) && !strcmp(args, "/locked /reads"), "GetArguments after it: %s", args);
    CHECK(!IShellLinkA_QueryInterface(a, &IID_IPersistFile, (void **)&f), "file");
    CHECK(LEFT(IPersistFile_Save(f, (const WCHAR *)none, TRUE)), "Save, a bad name");
    CHECK(!IShellLinkA_GetArguments(a, args, sizeof args) && !strcmp(args, "/locked /reads"), "GetArguments after it: %s", args);
    IPersistFile_Release(f);
    IShellLinkA_Release(a);
    CoUninitialize();
}

static void part_printer(void)
{
    BOOL (WINAPI *open)(LPWSTR, HANDLE *, void *) = fn("winspool.drv", "OpenPrinterW");
    DWORD (WINAPI *set)(HANDLE, LPCWSTR, LPCWSTR, DWORD, BYTE *, DWORD) = fn("winspool.drv", "SetPrinterDataExW");
    DWORD (WINAPI *list)(HANDLE, LPCWSTR, BYTE *, DWORD, DWORD *, DWORD *) = fn("winspool.drv", "EnumPrinterDataExW");
    BOOL (WINAPI *close)(HANDLE) = fn("winspool.drv", "ClosePrinter");
    HANDLE h = NULL; DWORD v = 1440, need = 0, n = 0; BYTE buf[512];
    CHECK(open((LPWSTR)L"Microsoft Print to PDF", &h, NULL), "printer");
    CHECK(!set(h, L"Locked", L"Reads", REG_DWORD, (BYTE *)&v, 4), "SetPrinterDataEx");
    CHECK(LEFT(list(h, (const WCHAR *)none, buf, sizeof buf, &need, &n)), "EnumPrinterDataEx, a bad key");
    CHECK(!list(h, L"Locked", buf, sizeof buf, &need, &n) && n == 1, "EnumPrinterDataEx after it: %lu", n);
    close(h);
}

static const struct { const char *name; void (*run)(void); } parts[] = {
    { "authz", part_authz }, { "etw", part_etw }, { "sam", part_sam }, { "boundary", part_boundary }, { "acl", part_acl },
    { "cmsg", part_cmsg }, { "nsi", part_nsi }, { "fwpm", part_fwpm },
    { "lookup", part_lookup }, { "symbols", part_symbols }, { "trace", part_trace }, { "binding", part_binding },
    { "factory", part_factory }, { "link", part_link }, { "printer", part_printer },
};
int main(int argc, char **argv)
{
    main_thread = GetCurrentThreadId();
    AddVectoredExceptionHandler(1, veh);
    none = (BYTE *)VirtualAlloc(NULL, 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
    int ran = 0;
    for (size_t i = 0; i < sizeof parts / sizeof *parts; i++) {
        if (argc > 1 && !strcmp(argv[1], "list")) { printf("%s\n", parts[i].name); ran++; continue; }
        if (argc > 1 && strcmp(argv[1], parts[i].name)) continue;
        const int before = g_fails;
        parts[i].run();
        printf("%s: %s\n", parts[i].name, g_fails == before ? "ok" : "FAILED"); fflush(stdout);
        ran++;
    }
    if (g_fails || !ran) { printf("%d failures\n", g_fails); return 1; }
    printf("TEST_LOCKED_READS_1440 OK\n");
    return 0;
}
