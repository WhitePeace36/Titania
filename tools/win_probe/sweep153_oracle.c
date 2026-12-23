/*
 * sweep153_oracle.c - suite "q1440cert": certificate stores whose registry key cannot be read (questions 112, 96).
 * Only keys of the own user are changed, and put back. Frame and output: see q1440.h.
 *   chain    CertGetCertificateChain when CurrentUser\Disallowed cannot be read, and while another user is impersonated
 *   store    CertOpenStore, RESYNC and commits: denied keys, deleted keys, entries that vanish, contexts that are held
 *   commit   files opened for writing only, a collection with a member that cannot be written
 *   msg      a message whose pfnStreamOutput raised or ended the thread, fed again
 */
#include "q1440.h"
#include <wincrypt.h>
#include <aclapi.h>
#include <sddl.h>
#include <tlhelp32.h>
#ifdef _MSC_VER
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "crypt32.lib")
#endif
#define ENC (X509_ASN_ENCODING | PKCS_7_ASN_ENCODING)
#define BASE L"Software\\Microsoft\\SystemCertificates"
static HCRYPTPROV g_cp;
static PCCERT_CONTEXT cert(const WCHAR *name)
{
    static int made;
    CRYPT_KEY_PROV_INFO kpi;
    BYTE nm[200];
    CERT_NAME_BLOB sub;
    HCRYPTKEY k;
    WCHAR cont[60];
    _snwprintf(cont, 60, L"q1440c_%lu", GetCurrentProcessId());
    if (!made++) {
        if (!CryptAcquireContextW(&g_cp, cont, MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_NEWKEYSET)) return NULL;
        CryptGenKey(g_cp, AT_SIGNATURE, (1024u << 16) | CRYPT_EXPORTABLE, &k); CryptDestroyKey(k);
    }
    sub.cbData = sizeof nm; sub.pbData = nm;
    CertStrToNameW(X509_ASN_ENCODING, name, CERT_X500_NAME_STR, NULL, nm, &sub.cbData, NULL);
    memset(&kpi, 0, sizeof kpi); kpi.pwszContainerName = cont; kpi.pwszProvName = (WCHAR *)MS_ENH_RSA_AES_PROV_W; kpi.dwProvType = PROV_RSA_AES; kpi.dwKeySpec = AT_SIGNATURE;
    return CertCreateSelfSignCertificate(g_cp, &sub, 0, &kpi, NULL, NULL, NULL, NULL);
}
static void cert_done(void) { HCRYPTPROV p; WCHAR c[60]; _snwprintf(c, 60, L"q1440c_%lu", GetCurrentProcessId()); if (g_cp) CryptReleaseContext(g_cp, 0); CryptAcquireContextW(&p, c, MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_DELETEKEYSET); }
/* how: 0 as before, 1 nobody may read, 2 nobody may write. Without inheritance to the keys below: SetNamedSecurityInfoW left them unreadable for ever */
static DWORD acl(const WCHAR *key, int how)
{
    static struct { WCHAR k[400]; BYTE sd[1024]; } old[8];
    PSECURITY_DESCRIPTOR sd = NULL;
    HKEY k;
    DWORD e, n;
    int i;
    e = (DWORD)RegOpenKeyExW(HKEY_CURRENT_USER, key, 0, READ_CONTROL | WRITE_DAC, &k);
    if (e) return e;
    for (i = 0; i < 7 && old[i].k[0] && wcscmp(old[i].k, key); i++) ;
    if (how) {
        if (!old[i].k[0]) { n = sizeof old[i].sd; e = (DWORD)RegGetKeySecurity(k, DACL_SECURITY_INFORMATION, old[i].sd, &n); if (!e) wcscpy(old[i].k, key); }
        ConvertStringSecurityDescriptorToSecurityDescriptorW(how == 1 ? L"D:P(D;;0x19;;;WD)(A;;KA;;;WD)" : L"D:P(D;;0x26;;;WD)(A;;KA;;;WD)", 1, &sd, NULL);
        if (!e) e = (DWORD)RegSetKeySecurity(k, DACL_SECURITY_INFORMATION, sd);
        LocalFree(sd);
    } else if (old[i].k[0]) { e = (DWORD)RegSetKeySecurity(k, DACL_SECURITY_INFORMATION, old[i].sd); old[i].k[0] = L'?'; old[i].k[1] = 0; }
    RegCloseKey(k);
    return e;
}
static DWORD readable(const WCHAR *key) { HKEY k; DWORD e = (DWORD)RegOpenKeyExW(HKEY_CURRENT_USER, key, 0, KEY_READ, &k); if (!e) RegCloseKey(k); return e; }
static HCERTSTORE cu(const WCHAR *name, DWORD f) { return CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0, CERT_SYSTEM_STORE_CURRENT_USER | f, name); }
static int count(HCERTSTORE s) { int n = 0; PCCERT_CONTEXT c = NULL; while (s && (c = CertEnumCertificatesInStore(s, c)) != NULL) n++; return n; }
static void hash_name(PCCERT_CONTEXT c, WCHAR *o) { BYTE h[20]; DWORD n = 20, i; CertGetCertificateContextProperty(c, CERT_SHA1_HASH_PROP_ID, h, &n); for (i = 0; i < 20; i++) _snwprintf(o + 2 * i, 3, L"%02X", h[i]); }
static int system_token(void)
{
    HANDLE s = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0), p, t, d;
    PROCESSENTRY32W pe;
    int ok = 0;
    BOOL b;
    { TOKEN_PRIVILEGES tp; HANDLE me; OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES, &me); tp.PrivilegeCount = 1; LookupPrivilegeValueW(NULL, L"SeDebugPrivilege", &tp.Privileges[0].Luid); tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED; AdjustTokenPrivileges(me, FALSE, &tp, 0, NULL, NULL); CloseHandle(me); }
    pe.dwSize = sizeof pe;
    for (b = Process32FirstW(s, &pe); b && !ok; b = Process32NextW(s, &pe)) {
        if (_wcsicmp(pe.szExeFile, L"winlogon.exe")) continue;
        p = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pe.th32ProcessID);
        if (!p) continue;
        if (OpenProcessToken(p, TOKEN_DUPLICATE | TOKEN_QUERY, &t)) { if (DuplicateTokenEx(t, TOKEN_QUERY | TOKEN_IMPERSONATE, NULL, SecurityImpersonation, TokenImpersonation, &d)) ok = SetThreadToken(NULL, d); CloseHandle(t); }
        CloseHandle(p);
    }
    CloseHandle(s);
    return ok;
}
static void chain(PCCERT_CONTEXT c, HCERTCHAINENGINE en, char *o)
{
    CERT_CHAIN_PARA p;
    PCCERT_CHAIN_CONTEXT x = NULL;
    BOOL r;
    memset(&p, 0, sizeof p); p.cbSize = sizeof p;
    SetLastError(SEED);
    r = CertGetCertificateChain(en, c, NULL, NULL, &p, CERT_CHAIN_CACHE_ONLY_URL_RETRIEVAL, NULL, &x);
    if (!r) { sprintf(o, "FALSE/%08lX", GetLastError()); return; }
    { CERT_CHAIN_POLICY_PARA pp; CERT_CHAIN_POLICY_STATUS st; memset(&pp, 0, sizeof pp); pp.cbSize = sizeof pp; memset(&st, 0, sizeof st); st.cbSize = sizeof st; CertVerifyCertificateChainPolicy(CERT_CHAIN_POLICY_BASE, x, &pp, &st); sprintf(o, "TRUE status=%08lX policy=%08lX", x->TrustStatus.dwErrorStatus, st.dwError); }
    CertFreeCertificateChain(x);
}
static void grp_chain(int arg)
{
    static const char *const cn[] = { "normal", "Disallowed_denied", "Disallowed_Certificates_denied", "the_one_certificate_denied", "SystemCertificates_denied", "identification_level", "anonymous", "as_SYSTEM", "Root_denied" };
    int d, i, w;
    (void)arg;
    for (d = 0; d < 2; d++) for (i = 0; i < 9; i++) for (w = 0; w < 2; w++) {
        PCCERT_CONTEXT c;
        HCERTSTORE s;
        WCHAR one[400], h[50];
        const WCHAR *key = NULL;
        char before[100] = "not_asked", after[100], dis[60];
        BOOL imp = 1;
        DWORD e = 0, rd;
        if (!CASE("%s.%s.%s", d ? "certificate_in_CurrentUser_Disallowed" : "certificate_not_distrusted", cn[i], w ? "second_chain_in_the_process" : "first_chain")) continue;
        acl(BASE, 0); acl(BASE L"\\Disallowed", 0); acl(BASE L"\\Disallowed\\Certificates", 0); acl(BASE L"\\Root", 0);
        c = cert(L"CN=q1440 chain");
        if (!c) { SKIPROW("no_certificate"); NEXT_PROCESS(); }
        s = cu(L"Disallowed", 0); hash_name(c, h); _snwprintf(one, 400, BASE L"\\Disallowed\\Certificates\\%ls", h);
        if (d) CertAddCertificateContextToStore(s, c, CERT_STORE_ADD_ALWAYS, NULL);
        CertCloseStore(s, 0);
        if (w) chain(c, NULL, before);
        key = i == 1 ? BASE L"\\Disallowed" : i == 2 ? BASE L"\\Disallowed\\Certificates" : i == 3 ? one : i == 4 ? BASE : i == 8 ? BASE L"\\Root" : NULL;
        if (key) e = acl(key, 1);
        rd = readable(key ? key : BASE L"\\Disallowed");
        if (i == 5) imp = ImpersonateSelf(SecurityIdentification);
        if (i == 6) imp = ImpersonateAnonymousToken(GetCurrentThread());
        if (i == 7) imp = system_token();
        SetLastError(SEED); s = cu(L"Disallowed", CERT_STORE_OPEN_EXISTING_FLAG | CERT_STORE_READONLY_FLAG);
        if (s) { PCCERT_CONTEXT f = CertFindCertificateInStore(s, ENC, 0, CERT_FIND_EXISTING, c, NULL); sprintf(dis, "opened,it_is_%s", f ? "there" : "missing"); if (f) CertFreeCertificateContext(f); CertCloseStore(s, 0); } else sprintf(dis, "NULL/%08lX", GetLastError());
        chain(c, NULL, after);
        RevertToSelf();
        if (key) acl(key, 0);
        s = cu(L"Disallowed", 0);
        { PCCERT_CONTEXT f = CertFindCertificateInStore(s, ENC, 0, CERT_FIND_EXISTING, c, NULL); if (f) CertDeleteCertificateFromStore(f); CertCloseStore(s, 0); }
        cert_done();
        CALL(imp); g_err = SEED;
        ROW("(impersonation) deny=%lu key_reads=%lu; first_chain=%s; CertOpenStore(Disallowed)=%s; chain=%s", e, rd, before, dis, after);
        NEXT_PROCESS();
    }
}
#define NAME L"Q1440s"
#define KEY BASE L"\\" NAME
static void wipe(void) { acl(KEY, 0); acl(KEY L"\\Certificates", 0); RegDeleteTreeW(HKEY_CURRENT_USER, KEY); }
static PCCERT_CONTEXT g_c[4];
static HCERTSTORE filled(void)
{
    HCERTSTORE s;
    int i;
    wipe();
    for (i = 0; i < 4; i++) { WCHAR n[40]; if (!g_c[i]) { _snwprintf(n, 40, L"CN=q1440 store %d", i); g_c[i] = cert(n); } }
    s = cu(NAME, 0);
    for (i = 0; i < 3; i++) CertAddCertificateContextToStore(s, g_c[i], CERT_STORE_ADD_ALWAYS, NULL);
    return s;
}
static void grp_store(int arg)
{
    static const char *const on[] = { "key_denied", "Certificates_denied", "one_certificate_denied", "identification_level", "key_missing", "one_blob_is_rubbish", "one_blob_value_missing", "key_read_only" };
    static const char *const rn[] = { "nothing_changed", "one_added", "one_deleted", "one_deleted_that_is_held", "a_property_changed", "key_denied", "Certificates_denied", "one_certificate_denied", "key_deleted", "identification_level" };
    WCHAR one[400], h[50];
    int i, k;
    (void)arg;
    for (i = 0; i < 8; i++) for (k = 0; k < 3; k++) {
        static const struct { const char *n; DWORD f; } fl[] = { { "no_flag", 0 }, { "READONLY", CERT_STORE_READONLY_FLAG }, { "OPEN_EXISTING", CERT_STORE_OPEN_EXISTING_FLAG } };
        HCERTSTORE s;
        int n = -1;
        LONGLONG r; DWORD e;
        HKEY x;
        if (!CASE("CertOpenStore.%s.%s", on[i], fl[k].n)) continue;
        CertCloseStore(filled(), 0); hash_name(g_c[1], h); _snwprintf(one, 400, KEY L"\\Certificates\\%ls", h);
        if (i == 0) acl(KEY, 1);
        if (i == 1) acl(KEY L"\\Certificates", 1);
        if (i == 2) acl(one, 1);
        if (i == 3) ImpersonateSelf(SecurityIdentification);
        if (i == 4) RegDeleteTreeW(HKEY_CURRENT_USER, KEY);
        if (i == 5 || i == 6) { RegOpenKeyExW(HKEY_CURRENT_USER, one, 0, KEY_ALL_ACCESS, &x); if (i == 5) RegSetValueExW(x, L"Blob", 0, REG_BINARY, (const BYTE *)"rubbish", 7); else RegDeleteValueW(x, L"Blob"); RegCloseKey(x); }
        if (i == 7) acl(KEY, 2);
        CALL((s = cu(NAME, fl[k].f)) != NULL); r = g_ret; e = g_err;
        if (s) { n = count(s); CertCloseStore(s, 0); }
        RevertToSelf();
        if (i == 2) acl(one, 0);
        g_ret = r; g_err = e;
        ROW("certificates=%d of 3", n);
        wipe();
    }
    for (i = 0; i < 10; i++) {
        HCERTSTORE s, b;
        PCCERT_CONTEXT held, f, again, copy;
        int n0, n1;
        LONGLONG r; DWORD e;
        if (!CASE("CERT_STORE_CTRL_RESYNC.%s", rn[i])) continue;
        s = filled(); hash_name(g_c[1], h); _snwprintf(one, 400, KEY L"\\Certificates\\%ls", h);
        CertCloseStore(s, 0); s = cu(NAME, 0); n0 = count(s);
        held = CertFindCertificateInStore(s, ENC, 0, CERT_FIND_EXISTING, g_c[1], NULL);
        copy = CertFindCertificateInStore(s, ENC, 0, CERT_FIND_EXISTING, g_c[0], NULL); CertFreeCertificateContext(copy);
        b = cu(NAME, 0);
        if (i == 1) CertAddCertificateContextToStore(b, g_c[3], CERT_STORE_ADD_ALWAYS, NULL);
        if (i == 2 || i == 3) CertDeleteCertificateFromStore(CertFindCertificateInStore(b, ENC, 0, CERT_FIND_EXISTING, g_c[i == 2 ? 0 : 1], NULL));
        if (i == 4) { CRYPT_DATA_BLOB v; f = CertFindCertificateInStore(b, ENC, 0, CERT_FIND_EXISTING, g_c[1], NULL); v.pbData = (BYTE *)L"name"; v.cbData = 10; CertSetCertificateContextProperty(f, CERT_FRIENDLY_NAME_PROP_ID, 0, &v); CertFreeCertificateContext(f); }
        CertCloseStore(b, 0);
        if (i == 5) acl(KEY, 1);
        if (i == 6) acl(KEY L"\\Certificates", 1);
        if (i == 7) acl(one, 1);
        if (i == 8) RegDeleteTreeW(HKEY_CURRENT_USER, KEY);
        if (i == 9) ImpersonateSelf(SecurityIdentification);
        CALL(CertControlStore(s, 0, CERT_STORE_CTRL_RESYNC, NULL)); r = g_ret; e = g_err;
        n1 = count(s);
        again = CertFindCertificateInStore(s, ENC, 0, CERT_FIND_EXISTING, g_c[1], NULL);
        f = CertFindCertificateInStore(s, ENC, 0, CERT_FIND_EXISTING, g_c[0], NULL);
        { DWORD z = 0; BOOL fn = again && CertGetCertificateContextProperty(again, CERT_FRIENDLY_NAME_PROP_ID, NULL, &z);
        RevertToSelf();
        if (i == 7) acl(one, 0);
        g_ret = r; g_err = e;
        ROW("certificates: before=%d after=%d; the_held_one: %s; another_one: %s; new_property_visible=%d", n0, n1, !again ? "gone" : again == held ? "same_pointer" : "new_pointer", !f ? "gone" : f == copy ? "same_pointer" : "new_pointer", fn); }
        wipe();
        NEXT_PROCESS();
    }
    {
        static const char *const an[] = { "add.key_deleted", "add.Certificates_denied", "add.key_read_only", "delete.key_deleted", "delete.key_denied", "set_property.key_deleted", "add.key_marked_for_deletion", "CertCloseStore.key_deleted" };
        for (i = 0; i < 8; i++) {
            HCERTSTORE s;
            PCCERT_CONTEXT f;
            LONGLONG r; DWORD e;
            CRYPT_DATA_BLOB v;
            if (i == 6) continue;
            if (!CASE("open_store.%s", an[i])) continue;
            s = filled(); f = CertFindCertificateInStore(s, ENC, 0, CERT_FIND_EXISTING, g_c[1], NULL);
            if (i == 0 || i == 3 || i == 5 || i == 6 || i == 7) RegDeleteTreeW(HKEY_CURRENT_USER, KEY);
            if (i == 1) acl(KEY L"\\Certificates", 1);
            if (i == 2) acl(KEY L"\\Certificates", 2);
            if (i == 4) acl(KEY, 1);
            v.pbData = (BYTE *)L"name"; v.cbData = 10;
            if (i < 3 || i == 6) CALL(CertAddCertificateContextToStore(s, g_c[3], CERT_STORE_ADD_ALWAYS, NULL));
            else if (i < 5) CALL(CertDeleteCertificateFromStore(CertDuplicateCertificateContext(f)));
            else if (i == 5) CALL(CertSetCertificateContextProperty(f, CERT_FRIENDLY_NAME_PROP_ID, 0, &v));
            else CALL(CertCloseStore(s, 0));
            r = g_ret; e = g_err;
            { int n = i == 7 ? -1 : count(s); DWORD k2; acl(KEY, 0); acl(KEY L"\\Certificates", 0); k2 = readable(KEY); { HCERTSTORE t = cu(NAME, CERT_STORE_READONLY_FLAG); int m = count(t); CertCloseStore(t, 0);
            g_ret = r; g_err = e;
            ROW("in_the_open_store=%d key_afterwards=%lu in_a_new_store=%d", n, k2, m); } }
            wipe();
        }
    }
    cert_done();
}
static void grp_commit(int arg)
{
    static const char *const n[] = { "FILE.GENERIC_WRITE_only.open", "FILE.GENERIC_READ_only.commit", "FILE.read_write.commit", "collection.one_member_cannot_be_written", "collection.the_first_member_cannot_be_written", "FILENAME.read_only_file.commit", "FILENAME.held_share_0.commit", "FILENAME.held_share_read.commit", "FILE.GENERIC_WRITE_only.open_with_CREATE_NEW" };
    int i;
    (void)arg;
    for (i = 0; i < 9; i++) {
        WCHAR a[MAX_PATH], b[MAX_PATH];
        HANDLE h = INVALID_HANDLE_VALUE;
        HCERTSTORE s = NULL, s2 = NULL, c = NULL;
        BOOL add = -1;
        DWORD ae = 0, ce = 0;
        BOOL cl;
        LONGLONG r; DWORD e;
        PCCERT_CONTEXT x;
        LARGE_INTEGER z1, z2;
        if (!CASE("%s", n[i])) continue;
        x = cert(L"CN=q1440 commit");
        path_in(a, L"a.sto"); path_in(b, L"b.sto"); SetFileAttributesW(a, FILE_ATTRIBUTE_NORMAL); DeleteFileW(a); DeleteFileW(b);
        s = CertOpenStore(CERT_STORE_PROV_FILENAME_W, ENC, 0, CERT_FILE_STORE_COMMIT_ENABLE_FLAG, a); CertAddCertificateContextToStore(s, x, CERT_STORE_ADD_ALWAYS, NULL); CertCloseStore(s, 0); CopyFileW(a, b, FALSE); s = NULL;
        z1.QuadPart = z2.QuadPart = -1;
        { HANDLE q = CreateFileW(a, GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL); GetFileSizeEx(q, &z1); CloseHandle(q); }
        switch (i) {
        case 0: case 1: case 2: case 8:
            h = CreateFileW(a, i == 0 || i == 8 ? GENERIC_WRITE : i == 1 ? GENERIC_READ : GENERIC_READ | GENERIC_WRITE, 7, NULL, i == 8 ? CREATE_ALWAYS : OPEN_EXISTING, 0, NULL);
            CALL((s = CertOpenStore(CERT_STORE_PROV_FILE, ENC, 0, CERT_FILE_STORE_COMMIT_ENABLE_FLAG, h)) != NULL); c = s; break;
        case 3: case 4:
            SetFileAttributesW(a, FILE_ATTRIBUTE_READONLY);
            s = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
            { HANDLE q = CreateFileW(a, GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL); s = CertOpenStore(CERT_STORE_PROV_FILE, ENC, 0, CERT_FILE_STORE_COMMIT_ENABLE_FLAG, q); }
            s2 = CertOpenStore(CERT_STORE_PROV_FILENAME_W, ENC, 0, CERT_FILE_STORE_COMMIT_ENABLE_FLAG, b);
            c = CertOpenStore(CERT_STORE_PROV_COLLECTION, 0, 0, 0, NULL);
            CertAddStoreToCollection(c, i == 3 ? s2 : s, CERT_PHYSICAL_STORE_ADD_ENABLE_FLAG, 1); CALL(CertAddStoreToCollection(c, i == 3 ? s : s2, CERT_PHYSICAL_STORE_ADD_ENABLE_FLAG, 0)); break;
        default:
            CALL((s = CertOpenStore(CERT_STORE_PROV_FILENAME_W, ENC, 0, CERT_FILE_STORE_COMMIT_ENABLE_FLAG, a)) != NULL); c = s;
            if (i == 5) SetFileAttributesW(a, FILE_ATTRIBUTE_READONLY); else h = CreateFileW(a, GENERIC_READ, i == 6 ? 0 : 1, NULL, OPEN_EXISTING, 0, NULL);
        }
        r = g_ret; e = g_err;
        if (c) {
            PCCERT_CONTEXT y = cert(L"CN=q1440 commit two");
            if (s2) { CertAddCertificateContextToStore(s, y, CERT_STORE_ADD_ALWAYS, NULL); CertAddCertificateContextToStore(s2, y, CERT_STORE_ADD_ALWAYS, NULL); }
            else CertAddCertificateContextToStore(c, y, CERT_STORE_ADD_ALWAYS, NULL);
            SetLastError(SEED); add = CertControlStore(c, 0, CERT_STORE_CTRL_COMMIT, NULL); ae = GetLastError();
            SetLastError(SEED); cl = CertCloseStore(c, 0); ce = GetLastError();
        } else cl = -1;
        if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
        { HANDLE q = CreateFileW(s2 ? b : a, GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL); GetFileSizeEx(q, &z2); CloseHandle(q); }
        g_ret = r; g_err = e;
        ROW("commit=%d/%lX CertCloseStore=%d/%lX %s_grew=%d", add, ae, cl, ce, s2 ? "the_member_that_can_be_written" : "file", z2.QuadPart > z1.QuadPart);
        SetFileAttributesW(a, FILE_ATTRIBUTE_NORMAL);
    }
    cert_done();
}
static BYTE m_data[4096], m_blob[8192]; static DWORD m_n; static volatile LONG m_calls, m_bytes, m_final; static int m_how;
static BOOL WINAPI m_out(const void *a, BYTE *p, DWORD n, BOOL f)
{
    (void)a; (void)p;
    m_calls++; m_bytes += (LONG)n; if (f) m_final++;
    if (m_calls == 1 && m_how == 1) RaiseException(0xE0001234, 0, 0, NULL);
    if (m_calls == 1 && m_how == 2) ExitThread(5);
    if (m_calls == 1 && m_how == 3) { SetLastError(4321); return FALSE; }
    return TRUE;
}
static HCRYPTMSG m_open(int decode, int stream)
{
    CMSG_SIGNED_ENCODE_INFO hi;
    CMSG_STREAM_INFO si;
    memset(&hi, 0, sizeof hi); hi.cbSize = sizeof hi;
    memset(&si, 0, sizeof si); si.cbContent = decode ? CMSG_INDEFINITE_LENGTH : sizeof m_data; si.pfnStreamOutput = m_out;
    return decode ? CryptMsgOpenToDecode(ENC, 0, 0, 0, NULL, &si) : CryptMsgOpenToEncode(ENC, 0, CMSG_SIGNED, &hi, NULL, stream ? &si : NULL);
}
static HCRYPTMSG g_m; static int g_dec; static volatile LONG t_r; static volatile DWORD t_e, t_x;
static DWORD WINAPI m_first(void *p) { const BYTE *b = g_dec ? m_blob : m_data; (void)p; CALL(CryptMsgUpdate(g_m, b, 2000, FALSE)); t_r = (LONG)g_ret; t_e = g_err; t_x = g_exc; return 0; }
static DWORD WINAPI m_second(void *p) { const BYTE *b = g_dec ? m_blob : m_data; (void)p; CALL(CryptMsgUpdate(g_m, b + 2000, (g_dec ? m_n : (DWORD)sizeof m_data) - 2000, TRUE)); t_r = (LONG)g_ret; t_e = g_err; t_x = g_exc; return 0; }
static void grp_msg(int arg)
{
    static const char *const h[] = { "callback_returns_TRUE", "callback_raises", "callback_calls_ExitThread", "callback_returns_FALSE" };
    int d;
    (void)arg;
    for (d = 0; d < 2; d++) for (m_how = 0; m_how < 4; m_how++) {
        HANDLE t;
        LONG r1; DWORD e1, x1, c1 = 0, w2;
        char s2[80] = "does_not_come_back", s3[60] = "-";
        LONG calls;
        if (!CASE("%s.first_piece.%s", d ? "decode" : "encode", h[m_how])) continue;
        g_dec = d; m_calls = 1; { HCRYPTMSG m = m_open(0, 0); m_n = sizeof m_blob; CryptMsgUpdate(m, m_data, sizeof m_data, TRUE); CryptMsgGetParam(m, CMSG_CONTENT_PARAM, 0, m_blob, &m_n); CryptMsgClose(m); }
        m_calls = m_bytes = m_final = 0; t_r = -1; t_e = t_x = 0;
        g_m = m_open(d, 1);
        t = CreateThread(NULL, 0, m_first, NULL, 0, NULL); WaitForSingleObject(t, 2000); GetExitCodeThread(t, &c1);
        r1 = t_r; e1 = t_e; x1 = t_x; calls = m_calls; t_r = -1; t_x = 0;
        t = CreateThread(NULL, 0, m_second, NULL, 0, NULL); w2 = WaitForSingleObject(t, 2000);
        if (!w2) { if (t_x) sprintf(s2, "raises_%08lX", t_x); else sprintf(s2, "%ld/%lX", t_r, t_e == SEED ? 0 : t_e); SetLastError(0); { BOOL b = CryptMsgClose(g_m); sprintf(s3, "%d/%lX", b, GetLastError()); } }
        CALL(r1); g_err = e1;
        ROW("raised=%08lX thread_exit=%lu calls=%ld; the_rest_of_the_message=%s calls=%ld bytes=%ld final=%ld; CryptMsgClose=%s", x1, c1, calls, s2, m_calls, m_bytes, m_final, s3);
        NEXT_PROCESS();
    }
}
static const Group groups[] = {
    { "cert_env", grp_env, 0, 0, 5000 },
    { "chain", grp_chain, 0, 0, 40000 },
    { "store", grp_store, 0, 0, 25000 },
    { "commit", grp_commit, 0, 0, 8000 },
    { "msg", grp_msg, 0, 0, 12000 },
};
int main(int argc, char **argv) { (void)guarded; (void)ROWST; return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440cert"); }
