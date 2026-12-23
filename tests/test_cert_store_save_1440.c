/* Wave 1440: certificate stores (and what else crypt32, wintrust and credui keep on disk) must say when nothing was saved,
 * and then nothing may have changed: not the store in memory, not the file. Bugs: CertControlStore(COMMIT), CertCloseStore,
 * CertAdd/Delete/SetProperty dropped the result of the write and returned TRUE.
 *   (no argument)  failures that need no full disk: a deleted key, a volatile parent, a missing directory; races
 *   full DIR       DIR and the prefix are on one small disk, which this fills
 *   links DIR      for cert_store_save.sh: a link, a file's mode, a read-only file */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>
#include <wincrypt.h>
#include <wintrust.h>
#include <mscat.h>
#include <mssip.h>
#include <wincred.h>

static int fails;
#define CHECK(c) do { SetLastError(0xBADF00D); if (!(c)) { printf("FAIL line %d: %s (error %lu)\n", __LINE__, #c, GetLastError()); fails++; } } while (0)
/* the call must fail with this error */
#define FAILS(c, e) do { SetLastError(0xBADF00D); BOOL r_ = (c); DWORD e_ = GetLastError(); \
    if (r_ || e_ != (DWORD)(e)) { printf("FAIL line %d: %s: returned %d, error %lu, expected FALSE, %lu\n", __LINE__, #c, r_, e_, (DWORD)(e)); fails++; } } while (0)
#define SYSTEM_KEYS L"Software\\Microsoft\\SystemCertificates\\"

static WCHAR dir[MAX_PATH];
static WCHAR *in_dir(WCHAR *buf, const WCHAR *name) { wsprintfW(buf, L"%s\\%s", dir, name); return buf; }

static PCCERT_CONTEXT base_cert;
/* the same certificate with another serial number */
static PCCERT_CONTEXT cert_variant(int i)
{
    DWORD n = base_cert->cbCertEncoded;
    BYTE *d = (BYTE *)malloc(n);
    PCCERT_CONTEXT c = NULL;
    memcpy(d, base_cert->pbCertEncoded, n);
    for (DWORD k = 0; k + 7 < n; k++)   /* [0] { INTEGER 2 }, then the serial number */
        if (d[k] == 0xA0 && d[k + 1] == 3 && d[k + 2] == 2 && d[k + 3] == 1 && d[k + 4] == 2 && d[k + 5] == 2) {
            d[k + 6 + d[k + 6]] = (BYTE)i;
            d[k + 5 + d[k + 6]] = (BYTE)(i >> 8);
            c = CertCreateCertificateContext(X509_ASN_ENCODING, d, n);
            break;
        }
    free(d);
    return c;
}
static int count(HCERTSTORE s) { int n = 0; PCCERT_CONTEXT c = NULL; while ((c = CertEnumCertificatesInStore(s, c))) n++; return n; }
static BOOL has(HCERTSTORE s, PCCERT_CONTEXT c)
{
    PCCERT_CONTEXT f = CertFindCertificateInStore(s, X509_ASN_ENCODING, 0, CERT_FIND_EXISTING, c, NULL);
    if (f) CertFreeCertificateContext(f);
    return f != NULL;
}
static BOOL set_name(PCCERT_CONTEXT c, DWORD flags, const WCHAR *name)
{
    CRYPT_DATA_BLOB b = { (DWORD)(lstrlenW(name) + 1) * 2, (BYTE *)name };
    return CertSetCertificateContextProperty(c, CERT_FRIENDLY_NAME_PROP_ID, flags, &b);
}
static BOOL name_is(PCCERT_CONTEXT c, const WCHAR *name)
{
    WCHAR b[64] = L""; DWORD n = sizeof b;
    BOOL ok = CertGetCertificateContextProperty(c, CERT_FRIENDLY_NAME_PROP_ID, b, &n);
    return name ? ok && !lstrcmpW(b, name) : !ok;
}
static HCERTSTORE file_store(const WCHAR *path, DWORD flags) { return CertOpenStore(CERT_STORE_PROV_FILENAME_W, 0, 0, CERT_FILE_STORE_COMMIT_ENABLE_FLAG | flags, path); }
static HCERTSTORE user_store(const WCHAR *name) { return CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0, CERT_SYSTEM_STORE_CURRENT_USER, name); }
static BOOL commit(HCERTSTORE s) { return CertControlStore(s, 0, CERT_STORE_CTRL_COMMIT, NULL); }
static BOOL add(HCERTSTORE s, PCCERT_CONTEXT c, DWORD how) { return CertAddCertificateContextToStore(s, c, how, NULL); }
static DWORD size_of(const WCHAR *path)
{
    WIN32_FILE_ATTRIBUTE_DATA a;
    return GetFileAttributesExW(path, GetFileExInfoStandard, &a) ? a.nFileSizeLow : ~0u;
}
static int certs_in(const WCHAR *path)
{
    HCERTSTORE s = CertOpenStore(CERT_STORE_PROV_FILENAME_W, 0, 0, CERT_STORE_OPEN_EXISTING_FLAG | CERT_STORE_READONLY_FLAG, path);
    int n = s ? count(s) : -1;
    if (s) CertCloseStore(s, 0);
    return n;
}

/* ---- a registry store that cannot be written: its key is gone */
static void test_registry_store(void)
{
    PCCERT_CONTEXT a = cert_variant(1), b = cert_variant(2), a2 = cert_variant(1), stored = NULL;
    HCERTSTORE s = user_store(L"TTSave"), mem = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
    CHECK(s && mem);
    if (!s || !mem) return;
    CHECK(CertAddCertificateContextToStore(s, a, CERT_STORE_ADD_NEW, &stored) && set_name(stored, 0, L"old"));
    HCERTSTORE again = user_store(L"TTSave");
    CHECK(count(again) == 1);
    CertCloseStore(again, 0);
    CHECK(set_name(a2, 0, L"new") && add(mem, b, CERT_STORE_ADD_NEW));
    CHECK(!RegDeleteTreeW(HKEY_CURRENT_USER, SYSTEM_KEYS L"TTSave"));

    FAILS(add(s, b, CERT_STORE_ADD_NEW), ERROR_KEY_DELETED);
    FAILS(add(s, b, CERT_STORE_ADD_ALWAYS), ERROR_KEY_DELETED);
    CHECK(count(s) == 1 && !has(s, b));
    FAILS(add(s, a2, CERT_STORE_ADD_REPLACE_EXISTING), ERROR_KEY_DELETED);
    CHECK(count(s) == 1 && name_is(stored, L"old"));
    FAILS(set_name(stored, 0, L"new"), ERROR_KEY_DELETED);
    CHECK(name_is(stored, L"old"));
    FAILS(CertSetCertificateContextProperty(stored, CERT_FRIENDLY_NAME_PROP_ID, 0, NULL), ERROR_KEY_DELETED);
    CHECK(name_is(stored, L"old"));
    PCCERT_CONTEXT src = CertEnumCertificatesInStore(mem, NULL);
    FAILS(CertAddCertificateLinkToStore(s, src, CERT_STORE_ADD_NEW, NULL), ERROR_KEY_DELETED);
    CHECK(count(s) == 1);
    HCERTSTORE col = CertOpenStore(CERT_STORE_PROV_COLLECTION, 0, 0, 0, NULL);
    CHECK(col && CertAddStoreToCollection(col, s, CERT_PHYSICAL_STORE_ADD_ENABLE_FLAG, 0));
    FAILS(add(col, b, CERT_STORE_ADD_NEW), ERROR_KEY_DELETED);
    CHECK(count(col) == 1 && count(s) == 1);
    CertCloseStore(col, 0);
    /* these two do not ask for the registry */
    CHECK(set_name(stored, CERT_SET_PROPERTY_IGNORE_PERSIST_ERROR_FLAG, L"mine") && name_is(stored, L"mine"));
    CHECK(set_name(stored, CERT_SET_PROPERTY_INHIBIT_PERSIST_FLAG, L"mine2") && name_is(stored, L"mine2"));
    CertFreeCertificateContext(src); CertFreeCertificateContext(stored);
    CertFreeCertificateContext(a); CertFreeCertificateContext(b); CertFreeCertificateContext(a2);
    CertCloseStore(mem, 0);
    CertCloseStore(s, 0);
}

/* ---- a file store whose directory is gone; the others in its collection are saved all the same */
static void test_file_store(void)
{
    WCHAR sub[MAX_PATH], lost[MAX_PATH], good[MAX_PATH];
    PCCERT_CONTEXT a = cert_variant(1);
    in_dir(sub, L"sub"); in_dir(good, L"good.sst");
    wsprintfW(lost, L"%s\\lost.sst", sub);
    CHECK(CreateDirectoryW(sub, NULL));
    HCERTSTORE s = file_store(lost, 0), g = file_store(good, 0), col = CertOpenStore(CERT_STORE_PROV_COLLECTION, 0, 0, 0, NULL);
    CHECK(s && g && col);
    if (!s || !g || !col) return;
    CHECK(CertAddStoreToCollection(col, s, 0, 2) && CertAddStoreToCollection(col, g, 0, 1));
    CHECK(DeleteFileW(lost) && RemoveDirectoryW(sub));
    CHECK(add(s, a, CERT_STORE_ADD_NEW) && add(g, a, CERT_STORE_ADD_NEW));
    FAILS(commit(col), ERROR_PATH_NOT_FOUND);
    CHECK(certs_in(good) == 1);
    CertCloseStore(col, 0);
    FAILS(commit(s), ERROR_PATH_NOT_FOUND);
    FAILS(commit(s), ERROR_PATH_NOT_FOUND);   /* (still not saved) */
    CHECK(count(s) == 1);
    FAILS(CertSaveStore(s, X509_ASN_ENCODING, CERT_STORE_SAVE_AS_STORE, CERT_STORE_SAVE_TO_FILENAME_W, lost, 0), ERROR_PATH_NOT_FOUND);
    FAILS(CertCloseStore(s, 0), ERROR_PATH_NOT_FOUND);
    CHECK(CertCloseStore(g, 0));

    /* contexts that are still out keep the store alive, not its save from being tried and reported */
    CHECK(CreateDirectoryW(sub, NULL));
    s = file_store(lost, 0);
    PCCERT_CONTEXT held = NULL;
    CHECK(s && CertAddCertificateContextToStore(s, a, CERT_STORE_ADD_NEW, &held));
    CHECK(CertCloseStore(s, 0) && certs_in(lost) == 1);
    CHECK(held && has(held->hCertStore, a));
    CertFreeCertificateContext(held);

    /* a handle that can only be written: what it holds is unknown, so it is not an empty store */
    HANDLE w = CreateFileW(good, GENERIC_WRITE, 7, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(w != INVALID_HANDLE_VALUE);
    HCERTSTORE bad = CertOpenStore(CERT_STORE_PROV_FILE, 0, 0, CERT_FILE_STORE_COMMIT_ENABLE_FLAG, w);
    CHECK(!bad && certs_in(good) == 1);
    CloseHandle(w);
    CertFreeCertificateContext(a);
}

/* ---- two threads add the same certificates to one store: each is there once */
#define RACE_CERTS 400
static PCCERT_CONTEXT race_certs[RACE_CERTS];
static HCERTSTORE race_store;
static volatile LONG race_added, race_at[RACE_CERTS];
static DWORD WINAPI race_adder(void *arg)
{
    (void)arg;
    for (int i = 0; i < RACE_CERTS; i++) {
        InterlockedIncrement(&race_at[i]);
        while (race_at[i] < 4) YieldProcessor();
        if (add(race_store, race_certs[i], CERT_STORE_ADD_NEW)) InterlockedIncrement(&race_added);
        else if (GetLastError() != (DWORD)CRYPT_E_EXISTS) InterlockedExchangeAdd(&race_added, 1000000);
    }
    return 0;
}
static void test_add_race(void)
{
    HANDLE th[4];
    race_store = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
    for (int i = 0; i < RACE_CERTS; i++) race_certs[i] = cert_variant(i);
    for (int i = 0; i < 4; i++) th[i] = CreateThread(NULL, 0, race_adder, NULL, 0, NULL);
    CHECK(WaitForMultipleObjects(4, th, TRUE, 60000) == WAIT_OBJECT_0);
    for (int i = 0; i < 4; i++) CloseHandle(th[i]);
    if (race_added != RACE_CERTS || count(race_store) != RACE_CERTS) {
        printf("FAIL: %ld of %d additions said TRUE, %d certificates\n", race_added, RACE_CERTS, count(race_store)); fails++;
    }
    for (int i = 0; i < RACE_CERTS; i++) CertFreeCertificateContext(race_certs[i]);
    CertCloseStore(race_store, 0);
}

/* ---- registrations below a volatile key: only volatile keys can be created there */
static BOOL make_volatile(HKEY root, const WCHAR *path)
{
    HKEY k;
    RegDeleteTreeW(root, path);
    if (RegCreateKeyExW(root, path, 0, NULL, REG_OPTION_VOLATILE, KEY_ALL_ACCESS, NULL, &k, NULL)) return FALSE;
    RegCloseKey(k);
    return TRUE;
}
#define OID_KEYS L"Software\\Microsoft\\Cryptography\\OID\\EncodingType 0\\CryptDllFindOIDInfo"
static void test_registrations(void)
{
    CHECK(make_volatile(HKEY_LOCAL_MACHINE, OID_KEYS));
    CRYPT_OID_INFO oi; memset(&oi, 0, sizeof oi);
    oi.cbSize = sizeof oi; oi.pszOID = "1.2.3.4.1440"; oi.pwszName = L"tt1440"; oi.dwGroupId = CRYPT_EXT_OR_ATTR_OID_GROUP_ID;
    FAILS(CryptRegisterOIDInfo(&oi, 0), ERROR_CHILD_MUST_BE_VOLATILE);

    CHECK(make_volatile(HKEY_CURRENT_USER, SYSTEM_KEYS L"Keys"));
    BYTE id[4] = { 1, 4, 4, 0 }, val[3] = { 1, 2, 3 }, got[8]; DWORD n = sizeof got;
    CRYPT_HASH_BLOB kid = { sizeof id, id }; CRYPT_DATA_BLOB v = { sizeof val, val };
    FAILS(CryptSetKeyIdentifierProperty(&kid, CERT_FRIENDLY_NAME_PROP_ID, 0, NULL, NULL, &v), ERROR_CHILD_MUST_BE_VOLATILE);
    CHECK(!CryptGetKeyIdentifierProperty(&kid, CERT_FRIENDLY_NAME_PROP_ID, 0, NULL, NULL, got, &n));
    CHECK(!RegDeleteTreeW(HKEY_CURRENT_USER, SYSTEM_KEYS L"Keys") && !RegDeleteTreeW(HKEY_LOCAL_MACHINE, OID_KEYS));
}
/* ---- a provider is written to several keys, and one of them cannot be made: the others are as before */
#define TRUST_KEYS L"Software\\Microsoft\\Cryptography\\Providers\\Trust\\"
#define SIP_KEYS L"Software\\Microsoft\\Cryptography\\OID\\EncodingType 0\\CryptSIPDll"
#define ONE L"\\{14400000-0000-0000-0000-000000000001}"
#define TWO L"\\{14400000-0000-0000-0000-000000000002}"
static BOOL value_is(HKEY root, const WCHAR *key, const WCHAR *name, const WCHAR *want)   /* want NULL: there is no such key */
{
    WCHAR b[64] = L""; DWORD n = sizeof b;
    LONG r = RegGetValueW(root, key, name, RRF_RT_REG_SZ, NULL, b, &n);
    SetLastError(r);
    return want ? !r && !lstrcmpW(b, want) : r == ERROR_FILE_NOT_FOUND;
}
static BOOL add_action(GUID *g, const WCHAR *dll)
{
    CRYPT_REGISTER_ACTIONID a = { sizeof a };
    CRYPT_TRUST_REG_ENTRY e = { sizeof e, (WCHAR *)dll, (WCHAR *)L"Function" };
    a.sInitProvider = a.sObjectProvider = a.sSignatureProvider = a.sCertificateProvider = a.sCertificatePolicyProvider = a.sFinalPolicyProvider = a.sTestPolicyProvider = a.sCleanupProvider = e;
    return WintrustAddActionID(g, 0, &a);
}
static BOOL add_sip(GUID *g, const WCHAR *dll)
{
    WCHAR *f = (WCHAR *)L"Function";
    SIP_ADD_NEWPROVIDER p = { sizeof p, g, (WCHAR *)dll, NULL, f, f, f, f, f, f };
    return CryptSIPAddProvider(&p);
}
/* a key that another thread makes while a registration that then fails is under way is not ours to remove. The other key is
 * volatile, so the registration cannot go on below it; it is deep, which leaves the time for the two to meet */
#define FUNCTION_KEYS L"Software\\Microsoft\\Cryptography\\OID\\EncodingType 1\\TT1440"
static volatile LONG rival_stop, rival_lost, rival_made, tries;
static DWORD WINAPI rival(void *arg)
{
    (void)arg;
    while (!rival_stop) {
        HKEY k; DWORD disp;
        if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, FUNCTION_KEYS, 0, NULL, REG_OPTION_VOLATILE, KEY_ALL_ACCESS, NULL, &k, &disp)) continue;
        if (disp == REG_CREATED_NEW_KEY) {
            rival_made++;
            for (LONG t = tries; tries - t < 2 && !rival_stop;) YieldProcessor();   /* the registration that met it has failed */
            if (RegSetValueExW(k, L"theirs", 0, REG_SZ, (const BYTE *)L"x", 4)) rival_lost++;
            RegDeleteKeyW(HKEY_LOCAL_MACHINE, FUNCTION_KEYS);
        }
        RegCloseKey(k);
        for (volatile int i = 0; i < 20000; i++) {}   /* it is gone for a moment */
    }
    return 0;
}
static void test_rival(void)
{
    char oid[2 * 120 + 1] = "";
    for (int i = 0; i < 120; i++) strcat(oid, i ? "\\1" : "1");
    HANDLE th = CreateThread(NULL, 0, rival, NULL, 0, NULL);
    for (DWORD end = GetTickCount() + 1000; (int)(GetTickCount() - end) < 0; tries++)
        if (CryptRegisterOIDFunction(X509_ASN_ENCODING, "TT1440", oid, L"tt.dll", NULL)) RegDeleteTreeW(HKEY_LOCAL_MACHINE, FUNCTION_KEYS);
    rival_stop = 1;
    CHECK(WaitForSingleObject(th, 10000) == WAIT_OBJECT_0);
    CloseHandle(th);
    if (rival_lost || !rival_made) { printf("FAIL: %ld of %ld keys of another thread removed\n", rival_lost, rival_made); fails++; }
}
static void test_half_providers(void)
{
    GUID one = { 0x14400000, 0, 0, { 0, 0, 0, 0, 0, 0, 0, 1 } }, two = one;
    two.Data4[7] = 2;
    CHECK(add_action(&one, L"old.dll") && add_sip(&one, L"old.dll"));
    CHECK(make_volatile(HKEY_LOCAL_MACHINE, TRUST_KEYS L"Signature") && make_volatile(HKEY_LOCAL_MACHINE, SIP_KEYS L"RemoveSignedDataMsg"));
    FAILS(add_action(&one, L"new.dll"), ERROR_CHILD_MUST_BE_VOLATILE);
    FAILS(add_action(&two, L"new.dll"), ERROR_CHILD_MUST_BE_VOLATILE);
    CHECK(value_is(HKEY_LOCAL_MACHINE, TRUST_KEYS L"Initialization" ONE, L"$DLL", L"old.dll"));
    CHECK(value_is(HKEY_LOCAL_MACHINE, TRUST_KEYS L"Message" ONE, L"$DLL", L"old.dll"));
    CHECK(value_is(HKEY_LOCAL_MACHINE, TRUST_KEYS L"Initialization" TWO, L"$DLL", NULL));
    CHECK(value_is(HKEY_LOCAL_MACHINE, TRUST_KEYS L"Message" TWO, L"$DLL", NULL));
    FAILS(add_sip(&one, L"new.dll"), ERROR_CHILD_MUST_BE_VOLATILE);
    FAILS(add_sip(&two, L"new.dll"), ERROR_CHILD_MUST_BE_VOLATILE);
    CHECK(value_is(HKEY_LOCAL_MACHINE, SIP_KEYS L"PutSignedDataMsg" ONE, L"Dll", L"old.dll"));
    CHECK(value_is(HKEY_LOCAL_MACHINE, SIP_KEYS L"PutSignedDataMsg" TWO, L"Dll", NULL));
    CHECK(!RegDeleteTreeW(HKEY_LOCAL_MACHINE, TRUST_KEYS L"Signature") && !RegDeleteTreeW(HKEY_LOCAL_MACHINE, SIP_KEYS L"RemoveSignedDataMsg"));
    CHECK(add_action(&one, L"new.dll") && add_sip(&one, L"new.dll"));
    CHECK(value_is(HKEY_LOCAL_MACHINE, TRUST_KEYS L"Cleanup" ONE, L"$DLL", L"new.dll") && value_is(HKEY_LOCAL_MACHINE, SIP_KEYS L"PutSignedDataMsg" ONE, L"Dll", L"new.dll"));
    CHECK(WintrustRemoveActionID(&one));
    CryptSIPRemoveProvider(&one);
}
/* what another writes into the keys of a registration that then fails stays (bug: a key made for the registration went with it) */
#define INIT_KEY TRUST_KEYS L"Initialization"
#define THREE L"\\{14400000-0000-0000-0000-000000000003}"
static volatile LONG round_no, round_end, round_done, theirs;
static DWORD WINAPI writer(void *arg)
{
    (void)arg;
    for (LONG n = 1; n <= 400; n++) {
        while (round_no != n) YieldProcessor();
        HKEY k, m; BOOL set = FALSE, met = FALSE;
        while (!set && round_end != n) {   /* once both values of the registration are there */
            if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, INIT_KEY THREE, 0, KEY_ALL_ACCESS, &k)) continue;
            set = !RegQueryValueExW(k, L"$Function", NULL, NULL, NULL, NULL) && !RegSetValueExW(k, L"$DLL", 0, REG_SZ, (const BYTE *)L"rival", 12) &&
                  !RegSetValueExW(k, L"more", 0, REG_SZ, (const BYTE *)L"rival", 12);
            RegCloseKey(k);
        }
        /* the key after it is made later: seen now, the value was there before the registration failed */
        while (set && !met && round_end != n)
            if (!RegOpenKeyExW(HKEY_LOCAL_MACHINE, TRUST_KEYS L"Message" THREE, 0, KEY_READ, &m)) { met = round_end != n; RegCloseKey(m); }
        theirs = met;
        while (round_end != n) YieldProcessor();
        round_done = n;
    }
    return 0;
}
static void test_rival_value(void)
{
    GUID three = { 0x14400000, 0, 0, { 0, 0, 0, 0, 0, 0, 0, 3 } };
    int met = 0, lost = 0, ours = 0;
    CHECK(make_volatile(HKEY_LOCAL_MACHINE, TRUST_KEYS L"Signature"));
    HANDLE th = CreateThread(NULL, 0, writer, NULL, 0, NULL);
    for (LONG n = 1; n <= 400; n++) {
        if (n & 1) RegDeleteTreeW(HKEY_LOCAL_MACHINE, INIT_KEY);   /* then that is made for the registration too */
        round_no = n;
        FAILS(add_action(&three, L"new.dll"), ERROR_CHILD_MUST_BE_VOLATILE);
        round_end = n;
        while (round_done != n) YieldProcessor();
        if (theirs) {
            met++;
            lost += !value_is(HKEY_LOCAL_MACHINE, INIT_KEY THREE, L"$DLL", L"rival") || !value_is(HKEY_LOCAL_MACHINE, INIT_KEY THREE, L"more", L"rival");
            ours += !value_is(HKEY_LOCAL_MACHINE, INIT_KEY THREE, L"$Function", NULL);
        }
        RegDeleteKeyW(HKEY_LOCAL_MACHINE, INIT_KEY THREE);
    }
    CHECK(WaitForSingleObject(th, 10000) == WAIT_OBJECT_0);
    CloseHandle(th);
    if (lost || ours || !met) { printf("FAIL: of %d values of another thread %d are lost, %d times ours stayed\n", met, lost, ours); fails++; }
    CHECK(!RegDeleteTreeW(HKEY_LOCAL_MACHINE, TRUST_KEYS L"Signature"));
}
#define PHYSICAL_KEYS SYSTEM_KEYS L"TTPhys\\PhysicalStores\\"
static BOOL add_physical(const WCHAR *name, DWORD flags, const void *par, DWORD len)
{
    CERT_PHYSICAL_STORE_INFO i = { sizeof i, NULL, 0, 0, { len, (BYTE *)par }, flags, 0 };
    i.pszOpenStoreProvider = (char *)sz_CERT_STORE_PROV_SYSTEM_REGISTRY_W;
    return CertRegisterPhysicalStore(L"TTPhys", CERT_SYSTEM_STORE_CURRENT_USER, name, &i, NULL);
}

/* ---- a full disk */
static HANDLE filler;
static void fill(void)
{
    static BYTE block[65536];
    WCHAR p[MAX_PATH]; DWORD w;
    filler = CreateFileW(in_dir(p, L"filler"), GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE, NULL);
    CHECK(filler != INVALID_HANDLE_VALUE);
    for (DWORD n = sizeof block; n; n /= 2) while (WriteFile(filler, block, n, &w, NULL) && w == n) {}
}
static void test_full(void)
{
    WCHAR sst[MAX_PATH], hnd[MAX_PATH], other[MAX_PATH], cdf[MAX_PATH], cat[MAX_PATH];
    PCCERT_CONTEXT a = cert_variant(1), a2 = cert_variant(1), mine = NULL;
    static WCHAR big[5000];
    HMODULE ui = LoadLibraryA("credui.dll");
    DWORD (WINAPI *store_sso)(PCWSTR, PCWSTR, PCWSTR, BOOL) = (void *)GetProcAddress(ui, "CredUIStoreSSOCredW");
    DWORD (WINAPI *read_sso)(PCWSTR, PWSTR *) = (void *)GetProcAddress(ui, "CredUIReadSSOCredW");
    for (int i = 0; i < 4999; i++) big[i] = L'x';   /* (more than what is left of a page) */
    CHECK(set_name(a2, 0, big));

    HCERTSTORE s = file_store(in_dir(sst, L"full.sst"), 0);
    CHECK(s && add(s, a, CERT_STORE_ADD_NEW) && commit(s));
    HANDLE f = CreateFileW(in_dir(hnd, L"handle.sst"), GENERIC_READ | GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 0, NULL);
    CHECK(f != INVALID_HANDLE_VALUE);
    HCERTSTORE h = CertOpenStore(CERT_STORE_PROV_FILE, 0, 0, CERT_FILE_STORE_COMMIT_ENABLE_FLAG, f);
    CHECK(h && add(h, a, CERT_STORE_ADD_NEW) && commit(h));
    HCERTSTORE my = user_store(L"MY"), reg = user_store(L"TTFull");
    CHECK(my && CertAddCertificateContextToStore(my, a, CERT_STORE_ADD_NEW, &mine) && set_name(mine, 0, L"old"));
    CHECK(reg && add(reg, a, CERT_STORE_ADD_NEW));
    HANDLE c = CreateFileW(in_dir(cdf, L"full.cdf"), GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    char txt[600], dira[300]; DWORD w;
    WideCharToMultiByte(CP_ACP, 0, dir, -1, dira, sizeof dira, NULL, NULL);
    wsprintfA(txt, "[CatalogHeader]\r\nName=full.cat\r\nResultDir=%s\r\nCatalogVersion=2\r\nHashAlgorithms=SHA256\r\n", dira);
    CHECK(WriteFile(c, txt, lstrlenA(txt), &w, NULL) && CloseHandle(c));
    CRYPTCATCDF *cd = CryptCATCDFOpen(cdf, NULL);
    CHECK(cd != NULL);
    HKEY k;
    CHECK(!RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\TTFull", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, NULL));
    CHECK(store_sso && read_sso && store_sso(L"tt1440", L"first", L"pw", TRUE) == 0);
    CHECK(add_physical(L"P", 1, L"old.dll", 16));
    if (!s || !h || !my || !reg || !mine || !cd || !store_sso || !read_sso) return;
    DWORD sst_size = size_of(sst), hnd_size = size_of(hnd);
    fill();

    /* file stores: the change is made in memory, the commit fails (recorded on Windows 11 26100: 112), the file is as before */
    for (int i = 2; i < 40; i++) { PCCERT_CONTEXT x = cert_variant(i); CHECK(add(s, x, CERT_STORE_ADD_NEW) && add(h, x, CERT_STORE_ADD_NEW)); CertFreeCertificateContext(x); }
    FAILS(commit(s), ERROR_DISK_FULL);
    FAILS(commit(h), ERROR_DISK_FULL);
    CHECK(size_of(sst) == sst_size && certs_in(sst) == 1);
    CHECK(size_of(hnd) == hnd_size && certs_in(hnd) == 1);
    CHECK(count(s) == 39 && count(h) == 39);
    FAILS(CertSaveStore(s, X509_ASN_ENCODING, CERT_STORE_SAVE_AS_STORE, CERT_STORE_SAVE_TO_FILENAME_W, in_dir(other, L"other.sst"), 0), ERROR_DISK_FULL);
    HCERTSTORE s2 = file_store(sst, CERT_STORE_OPEN_EXISTING_FLAG);
    CHECK(s2 && add(s2, a2, CERT_STORE_ADD_REPLACE_EXISTING));
    if (s2) FAILS(CertCloseStore(s2, 0), ERROR_DISK_FULL);
    CHECK(size_of(sst) == sst_size && certs_in(sst) == 1);

    /* the user's own certificates: written through at once, so the change itself fails */
    PCCERT_CONTEXT b = cert_variant(50);
    CHECK(set_name(b, 0, big));
    FAILS(add(my, b, CERT_STORE_ADD_NEW), ERROR_DISK_FULL);
    HCERTSTORE mem = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
    PCCERT_CONTEXT in_mem = NULL;   /* (a link needs a context of a store) */
    CHECK(CertAddCertificateContextToStore(mem, b, CERT_STORE_ADD_NEW, &in_mem));
    FAILS(CertAddCertificateLinkToStore(my, in_mem, CERT_STORE_ADD_NEW, NULL), ERROR_DISK_FULL);
    CertFreeCertificateContext(in_mem); CertCloseStore(mem, 0);
    CHECK(count(my) == 1 && !has(my, b));
    FAILS(add(my, a2, CERT_STORE_ADD_REPLACE_EXISTING), ERROR_DISK_FULL);
    FAILS(set_name(mine, 0, big), ERROR_DISK_FULL);
    CHECK(count(my) == 1 && name_is(mine, L"old"));
    HCERTSTORE my2 = user_store(L"MY");
    PCCERT_CONTEXT m = CertEnumCertificatesInStore(my2, NULL);
    CHECK(m && name_is(m, L"old"));
    if (m) CertFreeCertificateContext(m);
    CertCloseStore(my2, 0);

    /* other registry stores: the registry says that it could not save (needs w1440-fix-registry-save, which makes
     * RegSetValueEx tell; before it these three and "P", "Q" and the last line below fail) */
    CHECK(RegSetValueExW(k, L"big", 0, REG_BINARY, (const BYTE *)big, sizeof big) == ERROR_DISK_FULL);
    FAILS(add(reg, b, CERT_STORE_ADD_NEW), ERROR_DISK_FULL);
    CHECK(count(reg) == 1);

    /* the other savers */
    CHECK(store_sso(L"tt1440", L"user", big + 4600, TRUE) != 0);
    WCHAR *who = NULL;
    CHECK(!read_sso(L"tt1440", &who) && who && !lstrcmpW(who, L"first"));
    CHECK(store_sso(L"tt1440b", L"user", big + 4600, TRUE) != 0 && read_sso(L"tt1440b", &who) == ERROR_NOT_FOUND);
    CHECK(CryptCATPutCatAttrInfo(cd->hCATStore, L"tt", 0x10010001, sizeof big, (BYTE *)big) != NULL);
    FAILS(CryptCATCDFClose(cd), ERROR_DISK_FULL);
    CHECK(size_of(in_dir(cat, L"full.cat")) == ~0u || !size_of(cat));

    /* room for the small values, not for the last one: none of them stays */
    LARGE_INTEGER back; back.QuadPart = -8192;
    CHECK(SetFilePointerEx(filler, back, NULL, FILE_END) && SetEndOfFile(filler));
    FAILS(add_physical(L"P", 2, big, sizeof big), ERROR_DISK_FULL);
    FAILS(add_physical(L"Q", 2, big, sizeof big), ERROR_DISK_FULL);
    DWORD flags = 0, fl = sizeof flags; WCHAR par[8]; DWORD pl = sizeof par;
    CHECK(!RegGetValueW(HKEY_CURRENT_USER, PHYSICAL_KEYS L"P", L"Flags", RRF_RT_REG_DWORD, NULL, &flags, &fl) && flags == 1);
    CHECK(!RegGetValueW(HKEY_CURRENT_USER, PHYSICAL_KEYS L"P", L"OpenParameters", RRF_RT_REG_BINARY, NULL, par, &pl) && !lstrcmpW(par, L"old.dll"));
    CHECK(value_is(HKEY_CURRENT_USER, PHYSICAL_KEYS L"Q", L"OpenStoreProvider", NULL));

    /* room again: what was not saved still can be */
    CloseHandle(filler);
    CHECK(commit(s) && certs_in(sst) == 39 && CertCloseStore(s, 0));
    CHECK(commit(h) && CertCloseStore(h, 0) && certs_in(hnd) == 39);
    CHECK(add(my, b, CERT_STORE_ADD_NEW) && set_name(mine, 0, L"new") && count(my) == 2);
    CHECK(CertDeleteCertificateFromStore(mine) && count(my) == 1);
    CHECK(add(reg, b, CERT_STORE_ADD_NEW) && count(reg) == 2);
    CertCloseStore(my, 0); CertCloseStore(reg, 0);
    CloseHandle(f);
}

/* ---- made by the script: link.sst -> real/target.sst (mode 664), closed\in.sst (an empty file in a directory without write
 * permission: written in place), closed\ro.sst (the same, read-only after the open) */
static void test_links(void)
{
    WCHAR p[MAX_PATH];
    PCCERT_CONTEXT a = cert_variant(1), b = cert_variant(2);
    HCERTSTORE s = file_store(in_dir(p, L"link.sst"), 0);
    CHECK(s && add(s, a, CERT_STORE_ADD_NEW) && commit(s) && CertCloseStore(s, 0) && certs_in(p) == 1);
    s = file_store(in_dir(p, L"closed\\in.sst"), 0);
    CHECK(s && add(s, a, CERT_STORE_ADD_NEW) && commit(s) && add(s, b, CERT_STORE_ADD_NEW) && CertCloseStore(s, 0) && certs_in(p) == 2);
    /* a file the open itself made, read-only after it: written (run16/sweep163 q1440.rostore.created.*) */
    s = file_store(in_dir(p, L"ro.sst"), 0);
    CHECK(s && add(s, a, CERT_STORE_ADD_NEW) && commit(s));
    CHECK(SetFileAttributesW(p, FILE_ATTRIBUTE_READONLY));
    CHECK(add(s, b, CERT_STORE_ADD_NEW) && commit(s) && certs_in(p) == 2);
    CHECK(CertCloseStore(s, 0));
    /* a file that was there: run9/sweep132 q1440.certstore.file.commit_enable.became_readonly.* */
    static const WCHAR *const names[] = { L"ro_commit.sst", L"ro_delete.sst", L"ro_close.sst" };
    for (int i = 0; i < 3; i++) {
        s = file_store(in_dir(p, names[i]), 0);
        CHECK(s && add(s, a, CERT_STORE_ADD_NEW) && commit(s) && CertCloseStore(s, 0));
        s = file_store(p, CERT_STORE_OPEN_EXISTING_FLAG);
        CHECK(s && SetFileAttributesW(p, FILE_ATTRIBUTE_READONLY));
        if (i == 0) CHECK(add(s, b, CERT_STORE_ADD_NEW) && commit(s) && certs_in(p) == 2);                   /* .add_then_COMMIT */
        if (i == 1) CHECK(CertDeleteCertificateFromStore(CertEnumCertificatesInStore(s, NULL)));   /* .delete */
        if (i == 2) CHECK(add(s, b, CERT_STORE_ADD_NEW));                                          /* .add_then_close */
        CHECK(CertCloseStore(s, 0) && certs_in(p) == (i == 1 ? 0 : 2));
        CHECK(GetFileAttributesW(p) & FILE_ATTRIBUTE_READONLY);
    }
    s = file_store(in_dir(p, L"closed\\ro.sst"), 0);   /* written in place (bug: 5 there, also for a file of another group) */
    CHECK(s && SetFileAttributesW(p, FILE_ATTRIBUTE_READONLY));
    CHECK(add(s, a, CERT_STORE_ADD_NEW) && commit(s));
    CHECK(CertCloseStore(s, 0) && certs_in(p) == 1);
    CHECK(GetFileAttributesW(p) & FILE_ATTRIBUTE_READONLY);
    in_dir(p, names[2]);
    /* read-only before the open: refused there, nothing changes (run16/sweep163 q1440.rostore.readonly_attribute.commit_enable*.open) */
    for (int k = 0; k < 2; k++) {
        SetLastError(0);
        s = file_store(p, k ? CERT_STORE_OPEN_EXISTING_FLAG : 0);
        DWORD e = GetLastError();
        CHECK(!s && e == ERROR_ACCESS_DENIED);
        CHECK(certs_in(p) == 2 && GetFileAttributesW(p) & FILE_ATTRIBUTE_READONLY);
    }
    /* CertSaveStore to a file name keeps refusing it: 5, nothing written */
    s = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
    CHECK(s && add(s, a, CERT_STORE_ADD_NEW));
    FAILS(CertSaveStore(s, X509_ASN_ENCODING, CERT_STORE_SAVE_AS_STORE, CERT_STORE_SAVE_TO_FILENAME_W, p, 0), ERROR_ACCESS_DENIED);
    CHECK(certs_in(p) == 2 && CertCloseStore(s, 0));
}

int main(int argc, char **argv)
{
    BYTE name[64]; DWORD nl = sizeof name;
    const char *mode = argc > 2 ? argv[1] : "plain";
    if (!CertStrToNameW(X509_ASN_ENCODING, L"CN=tt1440", CERT_X500_NAME_STR, NULL, name, &nl, NULL)) return 1;
    CERT_NAME_BLOB subj = { nl, name };
    base_cert = CertCreateSelfSignCertificate(0, &subj, 0, NULL, NULL, NULL, NULL, NULL);
    if (!base_cert) { printf("FAIL: CertCreateSelfSignCertificate: %lu\n", GetLastError()); return 1; }
    if (argc > 2) {
        MultiByteToWideChar(CP_ACP, 0, argv[2], -1, dir, MAX_PATH);
    } else {
        GetTempPathW(MAX_PATH, dir);
        wsprintfW(dir + lstrlenW(dir), L"tt1440_%lu", GetCurrentProcessId());
        CHECK(CreateDirectoryW(dir, NULL));
    }
    if (!strcmp(mode, "full")) test_full();
    else if (!strcmp(mode, "links")) test_links();
    else { test_registry_store(); test_file_store(); test_add_race(); test_half_providers(); test_rival(); test_rival_value(); test_registrations(); }
    if (fails) { printf("%s: %d failed\n", mode, fails); return 1; }
    printf("%s OK\n", mode);
    return 0;
}
