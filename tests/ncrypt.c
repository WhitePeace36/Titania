/* ncrypt: the Microsoft Software Key Storage Provider. Key properties (the set Windows 10 reports, as
 * Wine's ncrypt tests record it), handle lifetime, persisted keys (user and machine scope, names,
 * enumeration, deletion), BCRYPT_* / legacy / PKCS#8 (plain and password-encrypted) import and export,
 * ECCFULL blobs, secret agreement, NCryptEnumAlgorithms/EnumStorageProviders/IsAlgSupported/
 * TranslateHandle and the misuse of each (bad handles, flags, sizes, states). */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>
#include <bcrypt.h>
#include <ncrypt.h>
#include <wincrypt.h>

#ifndef NCRYPTBUFFER_ECC_CURVE_NAME
#define NCRYPTBUFFER_ECC_CURVE_NAME 60
#endif
#ifndef BCRYPT_ECDSA_ALGORITHM
#define BCRYPT_ECDSA_ALGORITHM L"ECDSA"
#define BCRYPT_ECDH_ALGORITHM L"ECDH"
#endif
#ifndef NCRYPT_ECC_CURVE_NAME_PROPERTY
#define NCRYPT_ECC_CURVE_NAME_PROPERTY L"ECCCurveName"
#endif
#ifndef NCRYPT_MACHINE_KEY
#define NCRYPT_MACHINE_KEY 0x00000001
#endif
#define RPC_NULL_REF HRESULT_FROM_WIN32(RPC_X_NULL_REF_POINTER)

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)
#define CHECKST(call, want) do { SECURITY_STATUS st_ = (call); if (st_ != (SECURITY_STATUS)(want)) { printf("FAIL line %d: %s = %#lx, want %#lx\n", __LINE__, #call, (unsigned long)st_, (unsigned long)(want)); fails++; } } while (0)

/* the 1024-bit public key of Wine's ncrypt test */
static UCHAR rsa_pub[] = {
    0x52, 0x53, 0x41, 0x31, 0x00, 0x04, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x01, 0x00, 0x01, 0xc7, 0x8f, 0xac, 0x2a, 0xce, 0xbf, 0xc9, 0x6c, 0x7b, 0x85, 0x74, 0x71, 0xbb, 0xff, 0xbb, 0x9b, 0x20, 0x03, 0x79, 0x17, 0x34,
    0xe7, 0x26, 0x91, 0x5c, 0x1f, 0x1b, 0x03, 0x3d, 0x46, 0xdf, 0xb6, 0xf2, 0x10, 0x55, 0xf0, 0x39, 0x55, 0x0a, 0xe3, 0x9c, 0x0c, 0x63, 0xc2, 0x14,
    0x03, 0x94, 0x51, 0x0d, 0xb4, 0x22, 0x09, 0xf2, 0x5c, 0xb2, 0xd1, 0xc3, 0xac, 0x6f, 0xa8, 0xc4, 0xac, 0xb8, 0xbc, 0x59, 0xe7, 0xed, 0x77, 0x6e,
    0xb1, 0x80, 0x58, 0x7d, 0xb2, 0x94, 0x46, 0xe5, 0x00, 0xe2, 0xb7, 0x33, 0x48, 0x7a, 0xd3, 0x78, 0xe9, 0x26, 0x01, 0xc7, 0x00, 0x7b, 0x41, 0x6d,
    0x94, 0x3a, 0xe1, 0x50, 0x2b, 0x9f, 0x6b, 0x1c, 0x08, 0xa3, 0xfc, 0x0a, 0x44, 0x81, 0x09, 0x41, 0x80, 0x23, 0x7b, 0xf6, 0x3f, 0xaf, 0x91, 0xa1,
    0x87, 0x75, 0x33, 0x15, 0xb8, 0xde, 0x32, 0x30, 0xb4, 0x5e, 0xfd };

static NCRYPT_PROV_HANDLE open_prov(void)
{
    NCRYPT_PROV_HANDLE p = 0;
    CHECKST(NCryptOpenStorageProvider(&p, MS_KEY_STORAGE_PROVIDER, 0), 0);
    return p;
}
static DWORD get_dword(NCRYPT_HANDLE h, const WCHAR *prop, SECURITY_STATUS *st)
{
    DWORD v = 0xdeadbeef, n = 0;
    *st = NCryptGetProperty(h, prop, (BYTE *)&v, sizeof v, &n, 0);
    if (!*st && n != 4) { printf("  %ls: size %lu\n", prop, n); *st = -1; }
    return v;
}
#define CHECK_DWORD(h, prop, want) do { SECURITY_STATUS s_; DWORD v_ = get_dword(h, prop, &s_); if (s_ || v_ != (DWORD)(want)) { printf("FAIL line %d: %ls = %#lx (st %#lx), want %#lx\n", __LINE__, prop, (unsigned long)v_, (unsigned long)s_, (unsigned long)(want)); fails++; } } while (0)
static int get_wstr(NCRYPT_HANDLE h, const WCHAR *prop, const WCHAR *want)
{
    WCHAR b[128]; DWORD n = 0;
    SECURITY_STATUS st = NCryptGetProperty(h, prop, (BYTE *)b, sizeof b, &n, 0);
    if (st || n != (wcslen(want) + 1) * 2 || wcscmp(b, want)) { printf("  %ls: st %#lx n %lu '%ls', want '%ls'\n", prop, (unsigned long)st, n, st ? L"" : b, want); return 0; }
    return 1;
}

/* ---- the property set of a key (bug: Name/Unique Name were NTE_NOT_FOUND on ephemeral keys, UI Policy/HWND/
 * Use Context/Modified NTE_NOT_SUPPORTED, Impl Type/Security Descr Support answered on keys, Lengths/Length/
 * Block Length assumed a 2048-bit default, Key Type was 0x20, Provider Handle a new provider) */
static void check_rsa1024_props(NCRYPT_PROV_HANDLE prov, NCRYPT_KEY_HANDLE key)
{
    BYTE b[256]; DWORD n;
    CHECK(get_wstr(key, NCRYPT_ALGORITHM_PROPERTY, L"RSA"));
    CHECK(get_wstr(key, NCRYPT_ALGORITHM_GROUP_PROPERTY, L"RSA"));
    CHECK_DWORD(key, NCRYPT_LENGTH_PROPERTY, 1024);
    CHECK_DWORD(key, NCRYPT_BLOCK_LENGTH_PROPERTY, 128);
    CHECK_DWORD(key, BCRYPT_SIGNATURE_LENGTH, 128);
    CHECK_DWORD(key, BCRYPT_PUBLIC_KEY_LENGTH, 1024);
    CHECK_DWORD(key, NCRYPT_EXPORT_POLICY_PROPERTY, 0);
    CHECK_DWORD(key, NCRYPT_KEY_USAGE_PROPERTY, NCRYPT_ALLOW_ALL_USAGES);
    CHECK_DWORD(key, NCRYPT_KEY_TYPE_PROPERTY, 0);
    NCRYPT_SUPPORTED_LENGTHS l = { 0 };
    CHECKST(NCryptGetProperty(key, NCRYPT_LENGTHS_PROPERTY, (BYTE *)&l, sizeof l, &n, 0), 0);
    CHECK(n == 16 && l.dwMinLength == 512 && l.dwMaxLength == 16384 && l.dwIncrement == 8 && l.dwDefaultLength == 1024);
    CHECKST(NCryptGetProperty(key, NCRYPT_NAME_PROPERTY, b, sizeof b, &n, 0), NTE_NOT_SUPPORTED);
    CHECKST(NCryptGetProperty(key, NCRYPT_UNIQUE_NAME_PROPERTY, b, sizeof b, &n, 0), NTE_NOT_SUPPORTED);
    CHECKST(NCryptGetProperty(key, NCRYPT_UI_POLICY_PROPERTY, b, sizeof b, &n, 0), NTE_NOT_FOUND);
    CHECKST(NCryptGetProperty(key, NCRYPT_WINDOW_HANDLE_PROPERTY, b, sizeof b, &n, 0), NTE_NOT_FOUND);
    CHECKST(NCryptGetProperty(key, NCRYPT_USE_CONTEXT_PROPERTY, b, sizeof b, &n, 0), NTE_NOT_FOUND);
    CHECKST(NCryptGetProperty(key, NCRYPT_LAST_MODIFIED_PROPERTY, b, sizeof b, &n, 0), NTE_NOT_FOUND);
    CHECKST(NCryptGetProperty(key, NCRYPT_CERTIFICATE_PROPERTY, b, sizeof b, &n, 0), NTE_NOT_FOUND);
    CHECKST(NCryptGetProperty(key, NCRYPT_IMPL_TYPE_PROPERTY, b, sizeof b, &n, 0), NTE_NOT_SUPPORTED);
    CHECKST(NCryptGetProperty(key, NCRYPT_VERSION_PROPERTY, b, sizeof b, &n, 0), NTE_NOT_SUPPORTED);
    CHECKST(NCryptGetProperty(key, NCRYPT_SECURITY_DESCR_SUPPORT_PROPERTY, b, sizeof b, &n, 0), NTE_NOT_SUPPORTED);
    CHECKST(NCryptGetProperty(key, NCRYPT_MAX_NAME_LENGTH_PROPERTY, b, sizeof b, &n, 0), NTE_NOT_SUPPORTED);
    CHECKST(NCryptGetProperty(key, NCRYPT_SECURITY_DESCR_PROPERTY, b, sizeof b, &n, 0), NTE_BAD_FLAGS);
    CHECKST(NCryptGetProperty(key, NCRYPT_PIN_PROPERTY, b, sizeof b, &n, 0), NTE_NOT_SUPPORTED);
    CHECKST(NCryptGetProperty(key, BCRYPT_ALGORITHM_NAME, b, sizeof b, &n, 0), NTE_NOT_SUPPORTED);
    CHECKST(NCryptGetProperty(key, BCRYPT_KEY_LENGTH, b, sizeof b, &n, 0), NTE_NOT_SUPPORTED);
    CHECKST(NCryptGetProperty(key, BCRYPT_BLOCK_LENGTH, b, sizeof b, &n, 0), NTE_NOT_SUPPORTED);
    CHECKST(NCryptGetProperty(key, L"My Custom Property", b, sizeof b, &n, 0), NTE_NOT_SUPPORTED);
    /* the key's provider handle, with a reference the caller frees */
    NCRYPT_PROV_HANDLE ph = 0;
    CHECKST(NCryptGetProperty(key, NCRYPT_PROVIDER_HANDLE_PROPERTY, NULL, 0, &n, 0), 0);
    CHECK(n == sizeof ph);
    CHECKST(NCryptGetProperty(key, NCRYPT_PROVIDER_HANDLE_PROPERTY, (BYTE *)&ph, sizeof ph, &n, 0), 0);
    CHECK(ph == prov);
    CHECKST(NCryptFreeObject(ph), 0);
}
static void test_properties(void)
{
    NCRYPT_PROV_HANDLE prov = open_prov();
    NCRYPT_KEY_HANDLE key = 0;
    BYTE b[256]; DWORD n, v;
    CHECKST(NCryptImportKey(prov, 0, BCRYPT_RSAPUBLIC_BLOB, NULL, &key, rsa_pub, sizeof rsa_pub, 0), 0);
    check_rsa1024_props(prov, key);
    /* sizes: a size query, a short buffer (the size, NTE_BUFFER_TOO_SMALL, buffer untouched), no size pointer */
    CHECKST(NCryptGetProperty(key, NCRYPT_ALGORITHM_PROPERTY, NULL, 0, &n, 0), 0);
    CHECK(n == sizeof L"RSA");
    memset(b, 0xcc, sizeof b);
    CHECKST(NCryptGetProperty(key, NCRYPT_ALGORITHM_PROPERTY, b, 4, &n, 0), NTE_BUFFER_TOO_SMALL);
    CHECK(n == sizeof L"RSA" && b[0] == 0xcc);
    CHECKST(NCryptGetProperty(key, NCRYPT_LENGTH_PROPERTY, b, 3, &n, 0), NTE_BUFFER_TOO_SMALL);
    CHECKST(NCryptGetProperty(key, NCRYPT_LENGTH_PROPERTY, b, sizeof b, NULL, 0), RPC_NULL_REF);
    CHECKST(NCryptGetProperty(key, NULL, b, sizeof b, &n, 0), RPC_NULL_REF);
    CHECKST(NCryptGetProperty(key, NCRYPT_LENGTH_PROPERTY, b, sizeof b, &n, 0x100), NTE_BAD_FLAGS);
    CHECKST(NCryptGetProperty(key, NCRYPT_LENGTH_PROPERTY, b, sizeof b, &n, OWNER_SECURITY_INFORMATION), NTE_BAD_FLAGS);
    CHECKST(NCryptGetProperty(0, NCRYPT_LENGTH_PROPERTY, b, sizeof b, &n, 0), NTE_INVALID_HANDLE);
    CHECKST(NCryptGetProperty((NCRYPT_HANDLE)b, NCRYPT_LENGTH_PROPERTY, b, sizeof b, &n, 0), NTE_INVALID_HANDLE);
    /* property names are case-insensitive */
    CHECK_DWORD(key, L"length", 1024);
    /* setting: Length on a finished key succeeds and changes nothing; Name, Provider Handle and custom ones are not settable */
    v = 2048;
    CHECKST(NCryptSetProperty(key, NCRYPT_LENGTH_PROPERTY, (BYTE *)&v, 4, 0), 0);
    CHECK_DWORD(key, NCRYPT_LENGTH_PROPERTY, 1024);
    CHECKST(NCryptSetProperty(key, NCRYPT_LENGTH_PROPERTY, (BYTE *)&v, 2, 0), NTE_INVALID_PARAMETER);
    CHECKST(NCryptSetProperty(key, NCRYPT_NAME_PROPERTY, (BYTE *)L"Key name", sizeof L"Key name", 0), NTE_NOT_SUPPORTED);
    CHECKST(NCryptSetProperty(key, NCRYPT_PROVIDER_HANDLE_PROPERTY, (BYTE *)&prov, sizeof prov, 0), NTE_NOT_SUPPORTED);
    CHECKST(NCryptSetProperty(key, L"My Custom Property", (BYTE *)L"v", sizeof L"v", 0), NTE_NOT_SUPPORTED);
    CHECKST(NCryptSetProperty(key, NCRYPT_LENGTH_PROPERTY, NULL, 4, 0), RPC_NULL_REF);
    CHECKST(NCryptSetProperty(key, NULL, (BYTE *)&v, 4, 0), RPC_NULL_REF);
    CHECKST(NCryptSetProperty(key, NCRYPT_LENGTH_PROPERTY, (BYTE *)&v, 4, 0x100), NTE_BAD_FLAGS);
    CHECKST(NCryptSetProperty(0, NCRYPT_LENGTH_PROPERTY, (BYTE *)&v, 4, 0), NTE_INVALID_HANDLE);
    CHECKST(NCryptSetProperty(prov, NCRYPT_LENGTH_PROPERTY, (BYTE *)&v, 4, 0), NTE_NOT_SUPPORTED);
    /* UI policy, window handle, use context and certificate come back as set */
    NCRYPT_UI_POLICY ui = { 1, NCRYPT_UI_PROTECT_KEY_FLAG, L"title", L"friendly", L"desc" };
    CHECKST(NCryptSetProperty(key, NCRYPT_UI_POLICY_PROPERTY, (BYTE *)&ui, sizeof ui, 0), 0);
    CHECKST(NCryptGetProperty(key, NCRYPT_UI_POLICY_PROPERTY, NULL, 0, &n, 0), 0);
    CHECK(n == sizeof ui + sizeof L"title" + sizeof L"friendly" + sizeof L"desc");
    CHECKST(NCryptGetProperty(key, NCRYPT_UI_POLICY_PROPERTY, b, n - 1, &v, 0), NTE_BUFFER_TOO_SMALL);
    CHECKST(NCryptGetProperty(key, NCRYPT_UI_POLICY_PROPERTY, b, sizeof b, &n, 0), 0);
    NCRYPT_UI_POLICY *u = (NCRYPT_UI_POLICY *)b;
    CHECK(u->dwVersion == 1 && u->dwFlags == NCRYPT_UI_PROTECT_KEY_FLAG && u->pszCreationTitle && !wcscmp(u->pszCreationTitle, L"title") &&
          !wcscmp(u->pszFriendlyName, L"friendly") && !wcscmp(u->pszDescription, L"desc") && (BYTE *)u->pszCreationTitle > b && (BYTE *)u->pszDescription < b + n);
    CHECKST(NCryptSetProperty(key, NCRYPT_UI_POLICY_PROPERTY, (BYTE *)&ui, sizeof ui - 1, 0), NTE_INVALID_PARAMETER);
    HWND w = (HWND)(ULONG_PTR)0x1234;
    CHECKST(NCryptSetProperty(key, NCRYPT_WINDOW_HANDLE_PROPERTY, (BYTE *)&w, sizeof w, 0), 0);
    CHECKST(NCryptSetProperty(key, NCRYPT_WINDOW_HANDLE_PROPERTY, (BYTE *)&w, 2, 0), NTE_INVALID_PARAMETER);
    HWND w2 = 0;
    CHECKST(NCryptGetProperty(key, NCRYPT_WINDOW_HANDLE_PROPERTY, (BYTE *)&w2, sizeof w2, &n, 0), 0);
    CHECK(w2 == w && n == sizeof w);
    CHECKST(NCryptSetProperty(key, NCRYPT_USE_CONTEXT_PROPERTY, (BYTE *)L"ctx", 6 /* not NUL-terminated */, 0), 0);
    CHECK(get_wstr(key, NCRYPT_USE_CONTEXT_PROPERTY, L"ctx"));
    CHECKST(NCryptSetProperty(key, NCRYPT_CERTIFICATE_PROPERTY, (BYTE *)"\x30\x03\x02\x01\x01", 5, 0), 0);
    CHECKST(NCryptGetProperty(key, NCRYPT_CERTIFICATE_PROPERTY, b, sizeof b, &n, 0), 0);
    CHECK(n == 5 && b[0] == 0x30);
    CHECKST(NCryptSetProperty(key, NCRYPT_CERTIFICATE_PROPERTY, NULL, 0, 0), NTE_INVALID_PARAMETER);
    /* the security descriptor needs the security information flags; an ephemeral key has none */
    CHECKST(NCryptGetProperty(key, NCRYPT_SECURITY_DESCR_PROPERTY, b, sizeof b, &n, DACL_SECURITY_INFORMATION), NTE_NOT_SUPPORTED);
    NCryptFreeObject(key);

    /* provider properties */
    WCHAR name[128];
    CHECKST(NCryptGetProperty(prov, NCRYPT_NAME_PROPERTY, (BYTE *)name, sizeof name, &n, 0), 0);
    CHECK(!wcscmp(name, MS_KEY_STORAGE_PROVIDER) && n == sizeof MS_KEY_STORAGE_PROVIDER);
    CHECK_DWORD(prov, NCRYPT_IMPL_TYPE_PROPERTY, NCRYPT_IMPL_SOFTWARE_FLAG);
    CHECKST(NCryptGetProperty(prov, NCRYPT_ALGORITHM_PROPERTY, b, sizeof b, &n, 0), NTE_NOT_SUPPORTED);

    /* an unfinalized RSA key: the 1024-bit default; Length must be in NCRYPT_LENGTHS before finalizing */
    CHECKST(NCryptCreatePersistedKey(prov, &key, BCRYPT_RSA_ALGORITHM, NULL, 0, 0), 0);
    check_rsa1024_props(prov, key);
    v = 1000; CHECKST(NCryptSetProperty(key, NCRYPT_LENGTH_PROPERTY, (BYTE *)&v, 4, 0), 0);   /* increment 8 (bug: 64) */
    CHECK_DWORD(key, NCRYPT_LENGTH_PROPERTY, 1000);
    CHECK_DWORD(key, NCRYPT_BLOCK_LENGTH_PROPERTY, 125);
    v = 1001; CHECKST(NCryptSetProperty(key, NCRYPT_LENGTH_PROPERTY, (BYTE *)&v, 4, 0), NTE_INVALID_PARAMETER);
    v = 256; CHECKST(NCryptSetProperty(key, NCRYPT_LENGTH_PROPERTY, (BYTE *)&v, 4, 0), NTE_INVALID_PARAMETER);
    v = 0x7fffffff; CHECKST(NCryptSetProperty(key, NCRYPT_LENGTH_PROPERTY, (BYTE *)&v, 4, 0), NTE_INVALID_PARAMETER);
    v = 0x10; CHECKST(NCryptSetProperty(key, NCRYPT_EXPORT_POLICY_PROPERTY, (BYTE *)&v, 4, 0), NTE_INVALID_PARAMETER);
    v = NCRYPT_ALLOW_SIGNING_FLAG; CHECKST(NCryptSetProperty(key, NCRYPT_KEY_USAGE_PROPERTY, (BYTE *)&v, 4, 0), 0);
    CHECKST(NCryptFinalizeKey(key, 0x1000), NTE_BAD_FLAGS);
    CHECKST(NCryptFinalizeKey(key, 0), 0);
    CHECK_DWORD(key, NCRYPT_LENGTH_PROPERTY, 1000);
    CHECKST(NCryptFinalizeKey(key, 0), NTE_INVALID_HANDLE);   /* twice (Windows) */
    /* usage: signing only */
    BYTE hash[32] = { 1 }, out[256]; BCRYPT_PKCS1_PADDING_INFO pad = { BCRYPT_SHA256_ALGORITHM };
    CHECKST(NCryptSignHash(key, &pad, hash, 32, out, sizeof out, &n, NCRYPT_PAD_PKCS1_FLAG), 0);
    CHECK(n == 125);
    CHECKST(NCryptDecrypt(key, out, 125, NULL, out, sizeof out, &n, NCRYPT_PAD_PKCS1_FLAG), NTE_PERM);
    NCryptFreeObject(key);

    /* ECC: the curve's size and name; generic ECDSA needs ECCCurveName before finalizing */
    CHECKST(NCryptCreatePersistedKey(prov, &key, BCRYPT_ECDSA_P384_ALGORITHM, NULL, 0, 0), 0);
    CHECK_DWORD(key, NCRYPT_LENGTH_PROPERTY, 384);
    CHECK_DWORD(key, BCRYPT_SIGNATURE_LENGTH, 96);
    CHECK(get_wstr(key, NCRYPT_ECC_CURVE_NAME_PROPERTY, L"nistP384"));
    CHECK(get_wstr(key, NCRYPT_ALGORITHM_GROUP_PROPERTY, L"ECDSA"));
    CHECKST(NCryptGetProperty(key, NCRYPT_BLOCK_LENGTH_PROPERTY, b, sizeof b, &n, 0), NTE_NOT_SUPPORTED);
    v = 256; CHECKST(NCryptSetProperty(key, NCRYPT_LENGTH_PROPERTY, (BYTE *)&v, 4, 0), NTE_NOT_SUPPORTED);
    NCryptFreeObject(key);
    CHECKST(NCryptCreatePersistedKey(prov, &key, BCRYPT_ECDSA_ALGORITHM, NULL, 0, 0), 0);
    CHECKST(NCryptGetProperty(key, NCRYPT_LENGTH_PROPERTY, b, sizeof b, &n, 0), NTE_NOT_FOUND);
    CHECKST(NCryptFinalizeKey(key, 0), NTE_INVALID_PARAMETER);   /* no curve */
    CHECKST(NCryptSetProperty(key, NCRYPT_ECC_CURVE_NAME_PROPERTY, (BYTE *)L"bogus", sizeof L"bogus", 0), NTE_NOT_SUPPORTED);
    CHECKST(NCryptSetProperty(key, NCRYPT_ECC_CURVE_NAME_PROPERTY, (BYTE *)L"brainpoolP256r1", sizeof L"brainpoolP256r1", 0), 0);
    CHECK_DWORD(key, NCRYPT_LENGTH_PROPERTY, 256);
    CHECKST(NCryptFinalizeKey(key, 0), 0);
    CHECK(get_wstr(key, NCRYPT_ALGORITHM_PROPERTY, L"ECDSA"));   /* bug: it became ECDSA_P256 */
    CHECK(get_wstr(key, NCRYPT_ECC_CURVE_NAME_PROPERTY, L"brainpoolP256r1"));
    CHECKST(NCryptSetProperty(key, NCRYPT_ECC_CURVE_NAME_PROPERTY, (BYTE *)L"nistP256", sizeof L"nistP256", 0), NTE_PERM);
    CHECKST(NCryptSignHash(key, NULL, hash, 32, out, sizeof out, &n, 0), 0);
    CHECK(n == 64);
    CHECKST(NCryptVerifySignature(key, NULL, hash, 32, out, n, 0), 0);
    NCryptFreeObject(key);
    NCryptFreeObject(prov);
}

/* ---- handles: lifetime, misuse */
static DWORD WINAPI free_thread(void *k) { NCryptFreeObject((NCRYPT_KEY_HANDLE)k); return 0; }
static void test_handles(void)
{
    NCRYPT_PROV_HANDLE prov = open_prov(), p2 = 0;
    NCRYPT_KEY_HANDLE key = 0;
    BYTE hash[32] = { 2 }, sig[64]; DWORD n;
    CHECKST(NCryptOpenStorageProvider(NULL, NULL, 0), RPC_NULL_REF);
    CHECKST(NCryptOpenStorageProvider(&p2, MS_PLATFORM_CRYPTO_PROVIDER, 0), NTE_DEVICE_NOT_FOUND);
    CHECK(!p2);
    CHECKST(NCryptOpenStorageProvider(&p2, L"microsoft software key storage provider", 0), 0);   /* case-insensitive */
    CHECKST(NCryptFreeObject(p2), 0);
    CHECKST(NCryptFreeObject(p2), NTE_INVALID_HANDLE);   /* twice */
    CHECKST(NCryptFreeObject(0), NTE_INVALID_HANDLE);
    void *junk = calloc(1, 64);
    CHECKST(NCryptFreeObject((NCRYPT_HANDLE)junk), NTE_INVALID_HANDLE);
    free(junk);
    CHECK(!NCryptIsKeyHandle(prov) && !NCryptIsKeyHandle(0));
    /* the provider freed first: the key keeps working (Windows keeps the provider alive) */
    CHECKST(NCryptCreatePersistedKey(prov, &key, BCRYPT_ECDSA_P256_ALGORITHM, NULL, 0, 0), 0);
    CHECK(NCryptIsKeyHandle(key));
    CHECKST(NCryptFreeObject(prov), 0);
    CHECKST(NCryptFinalizeKey(key, 0), 0);
    CHECKST(NCryptSignHash(key, NULL, hash, 32, sig, sizeof sig, &n, 0), 0);
    CHECKST(NCryptVerifySignature(key, NULL, hash, 32, sig, n, 0), 0);
    CHECKST(NCryptCreatePersistedKey(prov, &key, BCRYPT_RSA_ALGORITHM, NULL, 0, 0), NTE_INVALID_HANDLE);   /* the handle is gone */
    /* its provider handle comes back (a handle reference) and works until freed */
    NCRYPT_PROV_HANDLE ph = 0;
    CHECKST(NCryptGetProperty(key, NCRYPT_PROVIDER_HANDLE_PROPERTY, (BYTE *)&ph, sizeof ph, &n, 0), 0);
    CHECK(ph == prov);
    CHECKST(NCryptIsAlgSupported(ph, BCRYPT_RSA_ALGORITHM, 0), 0);
    CHECKST(NCryptGetProperty(key, NCRYPT_PROVIDER_HANDLE_PROPERTY, (BYTE *)&ph, 2, &n, 0), NTE_BUFFER_TOO_SMALL);   /* no reference */
    CHECKST(NCryptFreeObject(ph), 0);
    CHECKST(NCryptFreeObject(ph), NTE_INVALID_HANDLE);
    CHECKST(NCryptFreeObject(key), 0);
    CHECKST(NCryptFreeObject(key), NTE_INVALID_HANDLE);
    CHECKST(NCryptSignHash(key, NULL, hash, 32, sig, sizeof sig, &n, 0), NTE_INVALID_HANDLE);
    CHECK(!NCryptIsKeyHandle(key));
    /* a key freed by another thread while this one signs with it: no crash, either result */
    prov = open_prov();
    for (int i = 0; i < 20; i++) {
        CHECKST(NCryptCreatePersistedKey(prov, &key, BCRYPT_ECDSA_P256_ALGORITHM, NULL, 0, 0), 0);
        CHECKST(NCryptFinalizeKey(key, 0), 0);
        HANDLE t = CreateThread(NULL, 0, free_thread, (void *)key, 0, NULL);
        for (int j = 0; j < 50; j++) {
            SECURITY_STATUS st = NCryptSignHash(key, NULL, hash, 32, sig, sizeof sig, &n, 0);
            if (st && st != NTE_INVALID_HANDLE) { printf("FAIL: sign during free: %#lx\n", (unsigned long)st); fails++; break; }
        }
        WaitForSingleObject(t, INFINITE); CloseHandle(t);
    }
    /* wrong handle types */
    CHECKST(NCryptCreatePersistedKey(key, &key, BCRYPT_RSA_ALGORITHM, NULL, 0, 0), NTE_INVALID_HANDLE);
    CHECKST(NCryptCreatePersistedKey(prov, &key, BCRYPT_RSA_ALGORITHM, NULL, 0, 1), NTE_BAD_FLAGS);
    CHECKST(NCryptCreatePersistedKey(prov, NULL, BCRYPT_RSA_ALGORITHM, NULL, 0, 0), RPC_NULL_REF);
    CHECKST(NCryptCreatePersistedKey(prov, &key, BCRYPT_AES_ALGORITHM, NULL, 0, 0), NTE_NOT_SUPPORTED);   /* no symmetric keys here */
    CHECKST(NCryptCreatePersistedKey(prov, &key, BCRYPT_SHA256_ALGORITHM, NULL, 0, 0), NTE_NOT_SUPPORTED);
    CHECKST(NCryptFinalizeKey(prov, 0), NTE_INVALID_HANDLE);
    CHECKST(NCryptDeleteKey(prov, 0), NTE_INVALID_HANDLE);
    CHECKST(NCryptSignHash(prov, NULL, hash, 32, sig, sizeof sig, &n, 0), NTE_INVALID_HANDLE);
    CHECKST(NCryptIsAlgSupported(key, BCRYPT_RSA_ALGORITHM, 0), NTE_INVALID_HANDLE);
    NCryptFreeObject(prov);
}

/* ---- operations: state, flags, sizes */
static void test_operations(void)
{
    NCRYPT_PROV_HANDLE prov = open_prov();
    NCRYPT_KEY_HANDLE key = 0, pub = 0;
    BYTE data[12] = "Hello world", out[256], pt[256], hash[32] = { 3 }; DWORD n;
    BCRYPT_PKCS1_PADDING_INFO pad = { BCRYPT_SHA256_ALGORITHM };
    CHECKST(NCryptCreatePersistedKey(prov, &key, BCRYPT_RSA_ALGORITHM, NULL, 0, 0), 0);
    /* before NCryptFinalizeKey: NTE_BAD_KEY_STATE (bug: NTE_INVALID_HANDLE) */
    CHECKST(NCryptEncrypt(key, data, sizeof data, NULL, NULL, 0, &n, NCRYPT_PAD_PKCS1_FLAG), NTE_BAD_KEY_STATE);
    CHECKST(NCryptSignHash(key, &pad, hash, 32, out, sizeof out, &n, NCRYPT_PAD_PKCS1_FLAG), NTE_BAD_KEY_STATE);
    CHECKST(NCryptExportKey(key, 0, BCRYPT_RSAPUBLIC_BLOB, NULL, out, sizeof out, &n, 0), NTE_BAD_KEY_STATE);
    CHECKST(NCryptFinalizeKey(key, 0), 0);
    /* unknown flags: NTE_BAD_FLAGS (bug: NTE_INVALID_PARAMETER) */
    CHECKST(NCryptEncrypt(key, data, sizeof data, NULL, NULL, 0, &n, 51342), NTE_BAD_FLAGS);
    CHECKST(NCryptDecrypt(key, out, 128, NULL, NULL, 0, &n, 0x100), NTE_BAD_FLAGS);
    CHECKST(NCryptSignHash(key, &pad, hash, 32, out, sizeof out, &n, 0x100), NTE_BAD_FLAGS);
    /* the size of a raw encryption, whatever the input; the encryption itself needs a full block (bug: the size query failed) */
    n = 0;
    CHECKST(NCryptEncrypt(key, data, sizeof data, NULL, NULL, 0, &n, NCRYPT_NO_PADDING_FLAG), 0);
    CHECK(n == 128);
    CHECKST(NCryptEncrypt(key, data, sizeof data, NULL, out, sizeof out, &n, NCRYPT_NO_PADDING_FLAG), NTE_INVALID_PARAMETER);
    CHECKST(NCryptEncrypt(key, data, sizeof data, NULL, out, 12, &n, NCRYPT_PAD_PKCS1_FLAG), NTE_BUFFER_TOO_SMALL);
    CHECKST(NCryptEncrypt(key, data, sizeof data, NULL, out, 128, &n, NCRYPT_PAD_PKCS1_FLAG), 0);
    CHECK(n == 128);
    CHECKST(NCryptEncrypt(key, NULL, sizeof data, NULL, out, 128, &n, NCRYPT_PAD_PKCS1_FLAG), RPC_NULL_REF);
    CHECKST(NCryptEncrypt(key, data, sizeof data, NULL, out, 128, NULL, NCRYPT_PAD_PKCS1_FLAG), RPC_NULL_REF);
    CHECKST(NCryptDecrypt(key, out, 128, NULL, pt, sizeof pt, &n, NCRYPT_PAD_PKCS1_FLAG), 0);
    CHECK(n == sizeof data && !memcmp(pt, data, sizeof data));
    CHECKST(NCryptDecrypt(key, NULL, 128, NULL, pt, sizeof pt, &n, NCRYPT_PAD_PKCS1_FLAG), RPC_NULL_REF);
    /* OAEP */
    BCRYPT_OAEP_PADDING_INFO oaep = { BCRYPT_SHA256_ALGORITHM, NULL, 0 };
    CHECKST(NCryptEncrypt(key, data, sizeof data, &oaep, out, 128, &n, NCRYPT_PAD_OAEP_FLAG), 0);
    CHECKST(NCryptDecrypt(key, out, 128, &oaep, pt, sizeof pt, &n, NCRYPT_PAD_OAEP_FLAG), 0);
    CHECK(n == sizeof data && !memcmp(pt, data, sizeof data));
    /* signatures: the size query, PSS, a signature of the wrong size (bug: NTE_BAD_SIGNATURE, Windows NTE_INVALID_PARAMETER) */
    CHECKST(NCryptSignHash(key, &pad, hash, 32, NULL, 0, &n, NCRYPT_PAD_PKCS1_FLAG), 0);
    CHECK(n == 128);
    CHECKST(NCryptSignHash(key, &pad, hash, 32, out, 127, &n, NCRYPT_PAD_PKCS1_FLAG), NTE_BUFFER_TOO_SMALL);
    CHECKST(NCryptSignHash(key, &pad, hash, 32, out, sizeof out, &n, NCRYPT_PAD_PKCS1_FLAG), 0);
    CHECKST(NCryptVerifySignature(key, &pad, hash, 32, out, 128, NCRYPT_PAD_PKCS1_FLAG), 0);
    CHECKST(NCryptVerifySignature(key, &pad, hash, 32, out, 4, NCRYPT_PAD_PKCS1_FLAG), NTE_INVALID_PARAMETER);
    CHECKST(NCryptVerifySignature(key, &pad, hash, 32, out, 129, NCRYPT_PAD_PKCS1_FLAG), NTE_INVALID_PARAMETER);
    out[5] ^= 1;
    CHECKST(NCryptVerifySignature(key, &pad, hash, 32, out, 128, NCRYPT_PAD_PKCS1_FLAG), NTE_BAD_SIGNATURE);
    CHECKST(NCryptVerifySignature(key, &pad, NULL, 32, out, 128, NCRYPT_PAD_PKCS1_FLAG), RPC_NULL_REF);
    BCRYPT_PSS_PADDING_INFO pss = { BCRYPT_SHA256_ALGORITHM, 32 };
    CHECKST(NCryptSignHash(key, &pss, hash, 32, out, sizeof out, &n, NCRYPT_PAD_PSS_FLAG), 0);
    CHECKST(NCryptVerifySignature(key, &pss, hash, 32, out, n, NCRYPT_PAD_PSS_FLAG), 0);
    /* a public key does not sign or decrypt */
    BYTE blob[1024];
    CHECKST(NCryptExportKey(key, 0, BCRYPT_RSAPUBLIC_BLOB, NULL, blob, sizeof blob, &n, 0), 0);
    CHECKST(NCryptImportKey(prov, 0, BCRYPT_RSAPUBLIC_BLOB, NULL, &pub, blob, n, 0), 0);
    CHECKST(NCryptVerifySignature(pub, &pss, hash, 32, out, 128, NCRYPT_PAD_PSS_FLAG), 0);
    CHECKST(NCryptSignHash(pub, &pad, hash, 32, out, sizeof out, &n, NCRYPT_PAD_PKCS1_FLAG), NTE_INVALID_PARAMETER);
    NCryptFreeObject(pub);
    NCryptFreeObject(key);
    /* ECDH keys do not sign, RSA keys do not agree */
    CHECKST(NCryptCreatePersistedKey(prov, &key, BCRYPT_ECDH_P256_ALGORITHM, NULL, 0, 0), 0);
    CHECKST(NCryptFinalizeKey(key, 0), 0);
    CHECKST(NCryptSignHash(key, NULL, hash, 32, out, sizeof out, &n, 0), NTE_NOT_SUPPORTED);
    CHECKST(NCryptEncrypt(key, data, sizeof data, NULL, out, sizeof out, &n, 0), NTE_NOT_SUPPORTED);
    NCryptFreeObject(key);
    NCryptFreeObject(prov);
}

/* ---- import and export */
static void test_import_export(void)
{
    NCRYPT_PROV_HANDLE prov = open_prov();
    NCRYPT_KEY_HANDLE key = 0, k2 = 0;
    BYTE blob[2048], blob2[2048], hash[32] = { 4 }, sig[512]; DWORD n, n2, v;
    BCRYPT_PKCS1_PADDING_INFO pad = { BCRYPT_SHA256_ALGORITHM };
    /* RSA blobs: the size must match exactly (bug: a trailing byte was accepted) */
    CHECKST(NCryptImportKey(prov, 0, BCRYPT_RSAPUBLIC_BLOB, NULL, &key, rsa_pub, sizeof rsa_pub - 1, 0), NTE_BAD_DATA);
    memcpy(blob, rsa_pub, sizeof rsa_pub); blob[sizeof rsa_pub] = 0;
    CHECKST(NCryptImportKey(prov, 0, BCRYPT_RSAPUBLIC_BLOB, NULL, &key, blob, sizeof rsa_pub + 1, 0), NTE_BAD_DATA);
    CHECKST(NCryptImportKey(prov, 0, BCRYPT_RSAPUBLIC_BLOB, NULL, &key, rsa_pub, sizeof rsa_pub, 49), NTE_BAD_FLAGS);
    CHECKST(NCryptImportKey(prov, 0, BCRYPT_RSAPUBLIC_BLOB, NULL, &key, NULL, 0, 0), NTE_INVALID_PARAMETER);
    CHECKST(NCryptImportKey(prov, 0, NULL, NULL, &key, rsa_pub, sizeof rsa_pub, 0), RPC_NULL_REF);
    CHECKST(NCryptImportKey(prov, 0, BCRYPT_RSAPUBLIC_BLOB, NULL, NULL, rsa_pub, sizeof rsa_pub, 0), RPC_NULL_REF);
    CHECKST(NCryptImportKey(0, 0, BCRYPT_RSAPUBLIC_BLOB, NULL, &key, rsa_pub, sizeof rsa_pub, 0), NTE_INVALID_HANDLE);
    CHECKST(NCryptImportKey(prov, 0, BCRYPT_RSAPUBLIC_BLOB, NULL, &key, blob, 4, 0), NTE_BAD_DATA);
    /* a huge cbModulus does not wrap the size check */
    memcpy(blob, rsa_pub, sizeof rsa_pub); ((BCRYPT_RSAKEY_BLOB *)blob)->cbModulus = 0xFFFFFFF0;
    CHECKST(NCryptImportKey(prov, 0, BCRYPT_RSAPUBLIC_BLOB, NULL, &key, blob, sizeof rsa_pub, 0), NTE_BAD_DATA);
    /* the export policy: private blobs need plaintext export; public ones are always there */
    CHECKST(NCryptCreatePersistedKey(prov, &key, BCRYPT_RSA_ALGORITHM, NULL, 0, 0), 0);
    CHECKST(NCryptFinalizeKey(key, 0), 0);
    CHECKST(NCryptExportKey(key, 0, BCRYPT_RSAPRIVATE_BLOB, NULL, blob, sizeof blob, &n, 0), NTE_NOT_SUPPORTED);
    CHECKST(NCryptExportKey(key, 0, NCRYPT_PKCS8_PRIVATE_KEY_BLOB, NULL, blob, sizeof blob, &n, 0), NTE_NOT_SUPPORTED);
    CHECKST(NCryptExportKey(key, 0, BCRYPT_RSAPUBLIC_BLOB, NULL, NULL, 0, &n, 0), 0);
    CHECK(n == sizeof rsa_pub);
    v = NCRYPT_ALLOW_EXPORT_FLAG | NCRYPT_ALLOW_PLAINTEXT_EXPORT_FLAG;
    CHECKST(NCryptSetProperty(key, NCRYPT_EXPORT_POLICY_PROPERTY, (BYTE *)&v, 4, 0), 0);   /* an ephemeral key may change it */
    CHECKST(NCryptExportKey(key, 0, BCRYPT_RSAPRIVATE_BLOB, NULL, NULL, 0, &n, 0), 0);
    CHECK(n == 283);
    CHECKST(NCryptExportKey(key, 0, BCRYPT_RSAFULLPRIVATE_BLOB, NULL, blob, sizeof blob, &n, 0), 0);
    CHECK(n == 603);
    CHECKST(NCryptExportKey(key, 0, BCRYPT_RSAFULLPRIVATE_BLOB, NULL, blob, 602, &n2, 0), NTE_BUFFER_TOO_SMALL);
    CHECKST(NCryptExportKey(key, 0, BCRYPT_RSAFULLPRIVATE_BLOB, NULL, blob, sizeof blob, NULL, 0), RPC_NULL_REF);
    CHECKST(NCryptExportKey(key, 0, NULL, NULL, blob, sizeof blob, &n2, 0), RPC_NULL_REF);
    CHECKST(NCryptExportKey(key, 0, BCRYPT_RSAFULLPRIVATE_BLOB, NULL, blob, sizeof blob, &n2, 0x100), NTE_BAD_FLAGS);
    CHECKST(NCryptExportKey(key, 0, L"NOSUCHBLOB", NULL, blob, sizeof blob, &n2, 0), NTE_NOT_SUPPORTED);
    CHECKST(NCryptImportKey(prov, 0, BCRYPT_RSAFULLPRIVATE_BLOB, NULL, &k2, blob, n, 0), 0);
    CHECKST(NCryptSignHash(k2, &pad, hash, 32, sig, sizeof sig, &n2, NCRYPT_PAD_PKCS1_FLAG), 0);
    CHECKST(NCryptVerifySignature(key, &pad, hash, 32, sig, n2, NCRYPT_PAD_PKCS1_FLAG), 0);
    CHECK_DWORD(k2, NCRYPT_EXPORT_POLICY_PROPERTY, 0);   /* an import starts without an export policy */
    NCryptFreeObject(k2);
    /* legacy CAPI blobs */
    CHECKST(NCryptExportKey(key, 0, LEGACY_RSAPRIVATE_BLOB, NULL, blob, sizeof blob, &n, 0), 0);
    CHECK(blob[0] == PRIVATEKEYBLOB);
    CHECKST(NCryptImportKey(prov, 0, LEGACY_RSAPRIVATE_BLOB, NULL, &k2, blob, n, 0), 0);
    NCryptFreeObject(k2);
    CHECKST(NCryptImportKey(prov, 0, LEGACY_RSAPRIVATE_BLOB, NULL, &k2, blob, 10, 0), NTE_BAD_DATA);
    /* PKCS#8, plain */
    CHECKST(NCryptExportKey(key, 0, NCRYPT_PKCS8_PRIVATE_KEY_BLOB, NULL, blob, sizeof blob, &n, 0), 0);
    CHECK(blob[0] == 0x30);
    CHECKST(NCryptImportKey(prov, 0, NCRYPT_PKCS8_PRIVATE_KEY_BLOB, NULL, &k2, blob, n, 0), 0);
    CHECK(get_wstr(k2, NCRYPT_ALGORITHM_PROPERTY, L"RSA"));
    NCryptFreeObject(k2);
    CHECKST(NCryptImportKey(prov, 0, NCRYPT_PKCS8_PRIVATE_KEY_BLOB, NULL, &k2, blob, n / 2, 0), NTE_BAD_DATA);
    /* PKCS#8 encrypted with a password, as .NET exports keys that only allow (non-plaintext) export
     * (bug: the parameters were ignored and the key went out in the clear) */
    static WCHAR pw[] = L"p4ssw\x00f6rd";
    static BYTE pbe[] = { 0x30, 0x0e, 0x04, 0x08, 1, 2, 3, 4, 5, 6, 7, 8, 0x02, 0x02, 0x07, 0xd0 };   /* PBEParameter: salt, 2000 iterations */
    NCryptBuffer bufs[3] = { { sizeof pw, NCRYPTBUFFER_PKCS_SECRET, pw },
                             { sizeof L"1.2.840.113549.1.12.1.3", NCRYPTBUFFER_PKCS_ALG_OID, (void *)L"1.2.840.113549.1.12.1.3" },
                             { sizeof pbe, NCRYPTBUFFER_PKCS_ALG_PARAM, pbe } };
    NCryptBufferDesc desc = { NCRYPTBUFFER_VERSION, 3, bufs };
    v = NCRYPT_ALLOW_EXPORT_FLAG;
    CHECKST(NCryptSetProperty(key, NCRYPT_EXPORT_POLICY_PROPERTY, (BYTE *)&v, 4, 0), 0);
    CHECKST(NCryptExportKey(key, 0, NCRYPT_PKCS8_PRIVATE_KEY_BLOB, NULL, blob2, sizeof blob2, &n2, 0), NTE_NOT_SUPPORTED);
    CHECKST(NCryptExportKey(key, 0, NCRYPT_PKCS8_PRIVATE_KEY_BLOB, &desc, NULL, 0, &n2, 0), 0);
    CHECKST(NCryptExportKey(key, 0, NCRYPT_PKCS8_PRIVATE_KEY_BLOB, &desc, blob2, sizeof blob2, &n2, 0), 0);
    CHECK(n2 > 100 && blob2[0] == 0x30 && n2 != n);
    NCryptBufferDesc desc1 = { NCRYPTBUFFER_VERSION, 1, bufs };
    CHECKST(NCryptImportKey(prov, 0, NCRYPT_PKCS8_PRIVATE_KEY_BLOB, &desc1, &k2, blob2, n2, 0), 0);
    CHECKST(NCryptSignHash(k2, &pad, hash, 32, sig, sizeof sig, &v, NCRYPT_PAD_PKCS1_FLAG), 0);
    CHECKST(NCryptVerifySignature(key, &pad, hash, 32, sig, v, NCRYPT_PAD_PKCS1_FLAG), 0);
    NCryptFreeObject(k2);
    static WCHAR wrong[] = L"wrong";
    NCryptBuffer wb = { sizeof wrong, NCRYPTBUFFER_PKCS_SECRET, wrong };
    NCryptBufferDesc wdesc = { NCRYPTBUFFER_VERSION, 1, &wb };
    CHECKST(NCryptImportKey(prov, 0, NCRYPT_PKCS8_PRIVATE_KEY_BLOB, &wdesc, &k2, blob2, n2, 0), NTE_BAD_DATA);
    CHECKST(NCryptImportKey(prov, 0, NCRYPT_PKCS8_PRIVATE_KEY_BLOB, NULL, &k2, blob2, n2, 0), NTE_BAD_DATA);   /* encrypted, no password */
    bufs[2].cbBuffer = 3;   /* broken PBE parameters */
    CHECKST(NCryptExportKey(key, 0, NCRYPT_PKCS8_PRIVATE_KEY_BLOB, &desc, blob2, sizeof blob2, &n2, 0), NTE_INVALID_PARAMETER);
    NCryptBufferDesc bad = { NCRYPTBUFFER_VERSION, 2, NULL };
    CHECKST(NCryptExportKey(key, 0, NCRYPT_PKCS8_PRIVATE_KEY_BLOB, &bad, blob2, sizeof blob2, &n2, 0), NTE_INVALID_PARAMETER);
    v = 0;
    CHECKST(NCryptSetProperty(key, NCRYPT_EXPORT_POLICY_PROPERTY, (BYTE *)&v, 4, 0), 0);
    bufs[2].cbBuffer = sizeof pbe;
    CHECKST(NCryptExportKey(key, 0, NCRYPT_PKCS8_PRIVATE_KEY_BLOB, &desc, blob2, sizeof blob2, &n2, 0), NTE_NOT_SUPPORTED);
    NCryptFreeObject(key);

    /* ECC: public blob round trip; the generic magic needs the curve in the parameters */
    CHECKST(NCryptCreatePersistedKey(prov, &key, BCRYPT_ECDSA_P256_ALGORITHM, NULL, 0, 0), 0);
    CHECKST(NCryptFinalizeKey(key, 0), 0);
    CHECKST(NCryptExportKey(key, 0, BCRYPT_ECCPUBLIC_BLOB, NULL, blob, sizeof blob, &n, 0), 0);
    CHECK(n == 72);
    CHECKST(NCryptImportKey(prov, 0, BCRYPT_ECCPUBLIC_BLOB, NULL, &k2, blob, n, 0), 0);
    CHECK(get_wstr(k2, NCRYPT_ALGORITHM_GROUP_PROPERTY, L"ECDSA") && get_wstr(k2, NCRYPT_ALGORITHM_PROPERTY, L"ECDSA_P256"));
    NCryptFreeObject(k2);
    ((BCRYPT_ECCKEY_BLOB *)blob)->dwMagic = BCRYPT_ECDSA_PUBLIC_GENERIC_MAGIC;
    CHECKST(NCryptImportKey(prov, 0, BCRYPT_ECCPUBLIC_BLOB, NULL, &k2, blob, n, 0), NTE_INVALID_PARAMETER);
    NCryptBuffer cb = { sizeof L"nistP256", NCRYPTBUFFER_ECC_CURVE_NAME, (void *)L"nistP256" };
    NCryptBufferDesc cdesc = { NCRYPTBUFFER_VERSION, 1, &cb };
    CHECKST(NCryptImportKey(prov, 0, BCRYPT_ECCPUBLIC_BLOB, &cdesc, &k2, blob, n, 0), 0);
    CHECK(get_wstr(k2, NCRYPT_ALGORITHM_PROPERTY, L"ECDSA") && get_wstr(k2, NCRYPT_ECC_CURVE_NAME_PROPERTY, L"nistP256"));
    CHECKST(NCryptSignHash(key, NULL, hash, 32, sig, sizeof sig, &n2, 0), 0);
    CHECKST(NCryptVerifySignature(k2, NULL, hash, 32, sig, n2, 0), 0);
    NCryptFreeObject(k2);
    cb.pvBuffer = (void *)L"nonsense"; cb.cbBuffer = sizeof L"nonsense";
    CHECKST(NCryptImportKey(prov, 0, BCRYPT_ECCPUBLIC_BLOB, &cdesc, &k2, blob, n, 0), NTE_NOT_SUPPORTED);
    /* ECCFULL through NCrypt */
    CHECKST(NCryptExportKey(key, 0, BCRYPT_ECCFULLPUBLIC_BLOB, NULL, blob, sizeof blob, &n, 0), 0);
    CHECK(((BCRYPT_ECCFULLKEY_BLOB *)blob)->dwMagic == BCRYPT_ECDSA_PUBLIC_GENERIC_MAGIC && ((BCRYPT_ECCFULLKEY_BLOB *)blob)->cbFieldLength == 32);
    CHECKST(NCryptImportKey(prov, 0, BCRYPT_ECCFULLPUBLIC_BLOB, NULL, &k2, blob, n, 0), 0);
    CHECK(get_wstr(k2, NCRYPT_ECC_CURVE_NAME_PROPERTY, L"nistP256"));
    CHECKST(NCryptVerifySignature(k2, NULL, hash, 32, sig, n2, 0), 0);
    NCryptFreeObject(k2);
    CHECKST(NCryptExportKey(key, 0, BCRYPT_ECCFULLPRIVATE_BLOB, NULL, blob, sizeof blob, &n, 0), NTE_NOT_SUPPORTED);   /* policy */
    CHECKST(NCryptImportKey(prov, 0, BCRYPT_ECCFULLPUBLIC_BLOB, NULL, &k2, blob, 40, 0), NTE_INVALID_PARAMETER);
    NCryptFreeObject(key);
    /* PKCS#8 of an ECDH key: ECDSA_P256 unless known otherwise (as Windows names imported EC keys) */
    CHECKST(NCryptCreatePersistedKey(prov, &key, BCRYPT_ECDH_P384_ALGORITHM, NULL, 0, 0), 0);
    v = NCRYPT_ALLOW_PLAINTEXT_EXPORT_FLAG;
    CHECKST(NCryptSetProperty(key, NCRYPT_EXPORT_POLICY_PROPERTY, (BYTE *)&v, 4, 0), 0);
    CHECKST(NCryptFinalizeKey(key, 0), 0);
    CHECKST(NCryptExportKey(key, 0, BCRYPT_ECCPRIVATE_BLOB, NULL, blob, sizeof blob, &n, 0), 0);
    CHECK(n == 8 + 3 * 48 && ((BCRYPT_ECCKEY_BLOB *)blob)->dwMagic == BCRYPT_ECDH_PRIVATE_P384_MAGIC);
    CHECKST(NCryptImportKey(prov, 0, BCRYPT_ECCPRIVATE_BLOB, NULL, &k2, blob, n, 0), 0);
    CHECK(get_wstr(k2, NCRYPT_ALGORITHM_PROPERTY, L"ECDH_P384"));
    /* secret agreement */
    NCRYPT_SECRET_HANDLE s1 = 0, s2 = 0; BYTE z1[64], z2[64]; DWORD l1, l2;
    CHECKST(NCryptSecretAgreement(key, k2, &s1, 0), 0);
    CHECKST(NCryptSecretAgreement(k2, key, &s2, 0), 0);
    CHECKST(NCryptDeriveKey(s1, BCRYPT_KDF_RAW_SECRET, NULL, z1, sizeof z1, &l1, 0), 0);
    CHECKST(NCryptDeriveKey(s2, BCRYPT_KDF_RAW_SECRET, NULL, z2, sizeof z2, &l2, 0), 0);
    CHECK(l1 == 48 && l2 == 48 && !memcmp(z1, z2, 48));
    CHECKST(NCryptDeriveKey(s1, BCRYPT_KDF_HASH, NULL, z1, sizeof z1, &l1, 0), 0);
    CHECK(l1 == 20);   /* SHA-1 by default */
    CHECKST(NCryptDeriveKey(s1, NULL, NULL, z1, sizeof z1, &l1, 0), RPC_NULL_REF);
    CHECKST(NCryptDeriveKey(key, BCRYPT_KDF_RAW_SECRET, NULL, z1, sizeof z1, &l1, 0), NTE_INVALID_HANDLE);
    CHECKST(NCryptGetProperty(s1, NCRYPT_LENGTH_PROPERTY, z1, sizeof z1, &l1, 0), NTE_NOT_SUPPORTED);
    CHECKST(NCryptFreeObject(s1), 0); CHECKST(NCryptFreeObject(s2), 0);
    CHECKST(NCryptFreeObject(s1), NTE_INVALID_HANDLE);
    CHECKST(NCryptDeriveKey(s1, BCRYPT_KDF_RAW_SECRET, NULL, z1, sizeof z1, &l1, 0), NTE_INVALID_HANDLE);
    CHECKST(NCryptSecretAgreement(key, k2, NULL, 0), RPC_NULL_REF);
    CHECKST(NCryptSecretAgreement(key, k2, &s1, 0x100), NTE_BAD_FLAGS);
    CHECKST(NCryptSecretAgreement(key, prov, &s1, 0), NTE_INVALID_HANDLE);
    NCryptFreeObject(k2);
    CHECKST(NCryptCreatePersistedKey(prov, &k2, BCRYPT_ECDH_P384_ALGORITHM, NULL, 0, 0), 0);
    CHECKST(NCryptSecretAgreement(key, k2, &s1, 0), NTE_BAD_KEY_STATE);
    NCryptFreeObject(k2);
    NCryptFreeObject(key);
    /* DH and DSA keys of the KSP */
    CHECKST(NCryptCreatePersistedKey(prov, &key, BCRYPT_DSA_ALGORITHM, NULL, 0, 0), 0);
    CHECK_DWORD(key, NCRYPT_LENGTH_PROPERTY, 1024);
    v = 1000; CHECKST(NCryptSetProperty(key, NCRYPT_LENGTH_PROPERTY, (BYTE *)&v, 4, 0), NTE_INVALID_PARAMETER);
    v = 1536; CHECKST(NCryptSetProperty(key, NCRYPT_LENGTH_PROPERTY, (BYTE *)&v, 4, 0), NTE_INVALID_PARAMETER);   /* FIPS 186-3 sizes only above 1024 */
    CHECKST(NCryptFinalizeKey(key, 0), 0);
    BYTE sh[20] = { 5 };
    CHECKST(NCryptSignHash(key, NULL, sh, 20, sig, sizeof sig, &n, 0), 0);
    CHECK(n == 40);
    CHECKST(NCryptVerifySignature(key, NULL, sh, 20, sig, n, 0), 0);
    CHECK(get_wstr(key, NCRYPT_ALGORITHM_GROUP_PROPERTY, L"DSA"));
    CHECKST(NCryptExportKey(key, 0, BCRYPT_DSA_PUBLIC_BLOB, NULL, blob, sizeof blob, &n, 0), 0);
    CHECKST(NCryptImportKey(prov, 0, BCRYPT_DSA_PUBLIC_BLOB, NULL, &k2, blob, n, 0), 0);
    CHECKST(NCryptVerifySignature(k2, NULL, sh, 20, sig, 40, 0), 0);
    NCryptFreeObject(k2);
    NCryptFreeObject(key);
    CHECKST(NCryptCreatePersistedKey(prov, &key, BCRYPT_DH_ALGORITHM, NULL, 0, 0), 0);
    v = 2048; CHECKST(NCryptSetProperty(key, NCRYPT_LENGTH_PROPERTY, (BYTE *)&v, 4, 0), 0);
    CHECKST(NCryptFinalizeKey(key, 0), 0);
    CHECK_DWORD(key, NCRYPT_LENGTH_PROPERTY, 2048);
    CHECK(get_wstr(key, NCRYPT_ALGORITHM_GROUP_PROPERTY, L"DH"));
    CHECKST(NCryptExportKey(key, 0, BCRYPT_DH_PUBLIC_BLOB, NULL, blob, sizeof blob, &n, 0), 0);
    CHECKST(NCryptImportKey(prov, 0, BCRYPT_DH_PUBLIC_BLOB, NULL, &k2, blob, n, 0), 0);
    CHECKST(NCryptSecretAgreement(key, k2, &s1, 0), 0);
    CHECKST(NCryptDeriveKey(s1, BCRYPT_KDF_RAW_SECRET, NULL, NULL, 0, &l1, 0), 0);
    CHECK(l1 == 256);
    NCryptFreeObject(s1); NCryptFreeObject(k2); NCryptFreeObject(key);
    /* wrapped import/export: not supported, a bad wrapping key is a bad handle */
    CHECKST(NCryptImportKey(prov, 0x1234, BCRYPT_RSAPUBLIC_BLOB, NULL, &key, rsa_pub, sizeof rsa_pub, 0), NTE_INVALID_HANDLE);
    NCryptFreeObject(prov);
}

/* ---- persisted keys */
static int enum_has(NCRYPT_PROV_HANDLE prov, DWORD flags, const WCHAR *name, const WCHAR *alg)
{
    NCryptKeyName *kn = NULL; void *state = NULL; int found = 0; SECURITY_STATUS st;
    while (!(st = NCryptEnumKeys(prov, NULL, &kn, &state, flags))) {
        if (!wcscmp(kn->pszName, name)) { found = 1; if (alg && wcscmp(kn->pszAlgid, alg)) { printf("  enum alg %ls\n", kn->pszAlgid); found = 2; } if ((kn->dwFlags & NCRYPT_MACHINE_KEY_FLAG) != (flags & NCRYPT_MACHINE_KEY_FLAG)) found = 3; }
        NCryptFreeBuffer(kn);
    }
    if (st != NTE_NO_MORE_ITEMS) found = 4;
    NCryptFreeBuffer(state);
    return found;
}
static void test_persisted(void)
{
    NCRYPT_PROV_HANDLE prov = open_prov();
    NCRYPT_KEY_HANDLE key = 0, k2 = 0;
    BYTE hash[32] = { 6 }, sig[512], b[512]; DWORD n, n2, v;
    BCRYPT_PKCS1_PADDING_INFO pad = { BCRYPT_SHA256_ALGORITHM };
    WCHAR name[64];
    /* user scope */
    CHECKST(NCryptCreatePersistedKey(prov, &key, BCRYPT_RSA_ALGORITHM, L"Titania-Test-Key", AT_KEYEXCHANGE, 0), 0);
    CHECK(get_wstr(key, NCRYPT_NAME_PROPERTY, L"Titania-Test-Key"));
    v = NCRYPT_ALLOW_DECRYPT_FLAG | NCRYPT_ALLOW_SIGNING_FLAG;
    CHECKST(NCryptSetProperty(key, NCRYPT_KEY_USAGE_PROPERTY, (BYTE *)&v, 4, 0), 0);
    CHECKST(NCryptOpenKey(prov, &k2, L"Titania-Test-Key", 0, 0), NTE_BAD_KEYSET);   /* not stored before finalizing */
    CHECKST(NCryptFinalizeKey(key, 0), 0);
    CHECKST(NCryptGetProperty(key, NCRYPT_UNIQUE_NAME_PROPERTY, (BYTE *)name, sizeof name, &n, 0), 0);
    CHECK(n > 2 && wcslen(name) > 4);
    FILETIME ft = { 0 };
    CHECKST(NCryptGetProperty(key, NCRYPT_LAST_MODIFIED_PROPERTY, (BYTE *)&ft, sizeof ft, &n, 0), 0);
    CHECK(n == sizeof ft && ft.dwHighDateTime > 0x01d00000);
    CHECKST(NCryptGetProperty(key, NCRYPT_SECURITY_DESCR_PROPERTY, b, sizeof b, &n, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION), 0);
    CHECK(n >= 20 && b[0] == 1 && IsValidSecurityDescriptor(b));
    /* a stored key's policy and usage are fixed */
    v = NCRYPT_ALLOW_PLAINTEXT_EXPORT_FLAG;
    CHECKST(NCryptSetProperty(key, NCRYPT_EXPORT_POLICY_PROPERTY, (BYTE *)&v, 4, 0), NTE_PERM);
    CHECKST(NCryptSetProperty(key, NCRYPT_KEY_USAGE_PROPERTY, (BYTE *)&v, 4, 0), NTE_PERM);
    CHECKST(NCryptSetProperty(key, NCRYPT_CERTIFICATE_PROPERTY, (BYTE *)"\x30\x00", 2, 0), 0);   /* stored with the key */
    CHECKST(NCryptSignHash(key, &pad, hash, 32, sig, sizeof sig, &n, NCRYPT_PAD_PKCS1_FLAG), 0);
    CHECKST(NCryptFreeObject(key), 0);
    CHECKST(NCryptCreatePersistedKey(prov, &key, BCRYPT_RSA_ALGORITHM, L"Titania-Test-Key", 0, 0), NTE_EXISTS);
    CHECKST(NCryptCreatePersistedKey(prov, &key, BCRYPT_RSA_ALGORITHM, L"titania-test-key", 0, 0), NTE_EXISTS);   /* names are case-insensitive */
    CHECK(!key);
    /* opened again (any case): the same key, usage, certificate and name */
    CHECKST(NCryptOpenKey(prov, &key, L"TITANIA-TEST-KEY", 0, 0), 0);
    CHECK(get_wstr(key, NCRYPT_NAME_PROPERTY, L"Titania-Test-Key"));
    CHECK_DWORD(key, NCRYPT_KEY_USAGE_PROPERTY, NCRYPT_ALLOW_DECRYPT_FLAG | NCRYPT_ALLOW_SIGNING_FLAG);
    CHECK_DWORD(key, NCRYPT_LENGTH_PROPERTY, 1024);
    CHECKST(NCryptGetProperty(key, NCRYPT_CERTIFICATE_PROPERTY, b, sizeof b, &n2, 0), 0);
    CHECK(n2 == 2 && b[0] == 0x30);
    CHECKST(NCryptVerifySignature(key, &pad, hash, 32, sig, n, NCRYPT_PAD_PKCS1_FLAG), 0);
    CHECK(enum_has(prov, 0, L"Titania-Test-Key", L"RSA") == 1);
    CHECK(!enum_has(prov, NCRYPT_MACHINE_KEY_FLAG, L"Titania-Test-Key", NULL));   /* not a machine key */
    CHECKST(NCryptOpenKey(prov, &k2, L"Titania-Test-Key", 0, NCRYPT_MACHINE_KEY_FLAG), NTE_BAD_KEYSET);
    /* NCRYPT_OVERWRITE_KEY_FLAG replaces it */
    CHECKST(NCryptCreatePersistedKey(prov, &k2, BCRYPT_ECDSA_P256_ALGORITHM, L"Titania-Test-Key", 0, NCRYPT_OVERWRITE_KEY_FLAG), 0);
    CHECKST(NCryptFinalizeKey(k2, 0), 0);
    CHECKST(NCryptFreeObject(k2), 0);
    CHECK(enum_has(prov, 0, L"Titania-Test-Key", L"ECDSA_P256") == 1);
    CHECKST(NCryptDeleteKey(key, 0), 0);   /* the old handle deletes the name; the handle goes with it */
    CHECKST(NCryptFreeObject(key), NTE_INVALID_HANDLE);
    CHECKST(NCryptOpenKey(prov, &key, L"Titania-Test-Key", 0, 0), NTE_BAD_KEYSET);
    CHECK(!enum_has(prov, 0, L"Titania-Test-Key", NULL));
    /* machine scope */
    CHECKST(NCryptCreatePersistedKey(prov, &key, BCRYPT_ECDH_P256_ALGORITHM, L"Titania-Machine", 0, NCRYPT_MACHINE_KEY_FLAG), 0);
    CHECKST(NCryptFinalizeKey(key, 0), 0);
    CHECK_DWORD(key, NCRYPT_KEY_TYPE_PROPERTY, NCRYPT_MACHINE_KEY);
    CHECKST(NCryptFreeObject(key), 0);
    CHECK(enum_has(prov, NCRYPT_MACHINE_KEY_FLAG, L"Titania-Machine", L"ECDH_P256") == 1);
    CHECK(!enum_has(prov, 0, L"Titania-Machine", NULL));
    CHECKST(NCryptOpenKey(prov, &key, L"Titania-Machine", 0, 0), NTE_BAD_KEYSET);
    CHECKST(NCryptOpenKey(prov, &key, L"Titania-Machine", 0, NCRYPT_MACHINE_KEY_FLAG), 0);
    CHECKST(NCryptDeleteKey(key, 0x100), NTE_BAD_FLAGS);
    CHECKST(NCryptDeleteKey(key, 0), 0);
    /* a generic-curve key comes back on its curve; a long name works */
    WCHAR longname[300];
    for (int i = 0; i < 299; i++) longname[i] = L'a' + i % 26;
    longname[299] = 0;
    CHECKST(NCryptCreatePersistedKey(prov, &key, BCRYPT_ECDSA_ALGORITHM, longname, 0, 0), 0);
    CHECKST(NCryptSetProperty(key, NCRYPT_ECC_CURVE_NAME_PROPERTY, (BYTE *)L"secP256k1", sizeof L"secP256k1", 0), 0);
    CHECKST(NCryptFinalizeKey(key, 0), 0);
    CHECKST(NCryptFreeObject(key), 0);
    CHECKST(NCryptOpenKey(prov, &key, longname, 0, 0), 0);
    CHECK(get_wstr(key, NCRYPT_ALGORITHM_PROPERTY, L"ECDSA") && get_wstr(key, NCRYPT_ECC_CURVE_NAME_PROPERTY, L"secP256k1"));
    CHECKST(NCryptDeleteKey(key, 0), 0);
    /* a named import is stored (public keys too) */
    NCryptBuffer nb = { sizeof L"Titania-Imported", NCRYPTBUFFER_PKCS_KEY_NAME, (void *)L"Titania-Imported" };
    NCryptBufferDesc nd = { NCRYPTBUFFER_VERSION, 1, &nb };
    CHECKST(NCryptImportKey(prov, 0, BCRYPT_RSAPUBLIC_BLOB, &nd, &key, rsa_pub, sizeof rsa_pub, 0), 0);
    CHECKST(NCryptImportKey(prov, 0, BCRYPT_RSAPUBLIC_BLOB, &nd, &k2, rsa_pub, sizeof rsa_pub, 0), NTE_EXISTS);
    CHECKST(NCryptFreeObject(key), 0);
    CHECKST(NCryptOpenKey(prov, &key, L"Titania-Imported", 0, 0), 0);
    CHECKST(NCryptExportKey(key, 0, BCRYPT_RSAPUBLIC_BLOB, NULL, b, sizeof b, &n, 0), 0);
    CHECK(n == sizeof rsa_pub && !memcmp(b, rsa_pub, n));
    CHECKST(NCryptDeleteKey(key, 0), 0);
    /* NCRYPT_DO_NOT_FINALIZE: the policy may follow, NCryptFinalizeKey stores it */
    CHECKST(NCryptCreatePersistedKey(prov, &key, BCRYPT_ECDSA_P256_ALGORITHM, NULL, 0, 0), 0);
    v = NCRYPT_ALLOW_PLAINTEXT_EXPORT_FLAG;
    CHECKST(NCryptSetProperty(key, NCRYPT_EXPORT_POLICY_PROPERTY, (BYTE *)&v, 4, 0), 0);
    CHECKST(NCryptFinalizeKey(key, 0), 0);
    BYTE p8[512]; DWORD p8l;
    CHECKST(NCryptExportKey(key, 0, NCRYPT_PKCS8_PRIVATE_KEY_BLOB, NULL, p8, sizeof p8, &p8l, 0), 0);
    NCryptFreeObject(key);
    CHECKST(NCryptImportKey(prov, 0, NCRYPT_PKCS8_PRIVATE_KEY_BLOB, &nd, &key, p8, p8l, NCRYPT_DO_NOT_FINALIZE_FLAG), 0);
    CHECKST(NCryptOpenKey(prov, &k2, L"Titania-Imported", 0, 0), NTE_BAD_KEYSET);
    CHECKST(NCryptSetProperty(key, NCRYPT_EXPORT_POLICY_PROPERTY, (BYTE *)&v, 4, 0), 0);
    CHECKST(NCryptExportKey(key, 0, BCRYPT_ECCPUBLIC_BLOB, NULL, b, sizeof b, &n, 0), NTE_BAD_KEY_STATE);
    CHECKST(NCryptFinalizeKey(key, 0), 0);
    CHECKST(NCryptFreeObject(key), 0);
    CHECKST(NCryptOpenKey(prov, &key, L"Titania-Imported", 0, 0), 0);
    CHECK_DWORD(key, NCRYPT_EXPORT_POLICY_PROPERTY, NCRYPT_ALLOW_PLAINTEXT_EXPORT_FLAG);
    CHECKST(NCryptExportKey(key, 0, NCRYPT_PKCS8_PRIVATE_KEY_BLOB, NULL, b, sizeof b, &n, 0), 0);
    CHECK(n == p8l && !memcmp(b, p8, n));
    CHECKST(NCryptDeleteKey(key, 0), 0);
    /* misuse */
    CHECKST(NCryptOpenKey(prov, &key, NULL, 0, 0), RPC_NULL_REF);
    CHECKST(NCryptOpenKey(prov, NULL, L"x", 0, 0), RPC_NULL_REF);
    CHECKST(NCryptOpenKey(prov, &key, L"x", 0, 0x100), NTE_BAD_FLAGS);
    CHECKST(NCryptOpenKey(0, &key, L"x", 0, 0), NTE_INVALID_HANDLE);
    CHECKST(NCryptOpenKey(prov, &key, L"no such key", 0, 0), NTE_BAD_KEYSET);
    NCryptKeyName *kn = NULL; void *state = NULL;
    CHECKST(NCryptEnumKeys(prov, NULL, NULL, &state, 0), RPC_NULL_REF);
    CHECKST(NCryptEnumKeys(prov, NULL, &kn, NULL, 0), RPC_NULL_REF);
    CHECKST(NCryptEnumKeys(prov, NULL, &kn, &state, 0x100), NTE_BAD_FLAGS);
    CHECKST(NCryptEnumKeys(0, NULL, &kn, &state, 0), NTE_INVALID_HANDLE);
    NCryptFreeObject(prov);
}

/* ---- the provider: algorithms, providers, CAPI handles */
static void test_provider(void)
{
    NCRYPT_PROV_HANDLE prov = open_prov(), p2 = 0;
    NCRYPT_KEY_HANDLE key = 0;
    NCryptAlgorithmName *algs = NULL; DWORD count = 0;
    CHECKST(NCryptIsAlgSupported(prov, BCRYPT_RSA_ALGORITHM, 0), 0);
    CHECKST(NCryptIsAlgSupported(prov, BCRYPT_DSA_ALGORITHM, NCRYPT_SILENT_FLAG), 0);
    CHECKST(NCryptIsAlgSupported(prov, BCRYPT_ECDH_ALGORITHM, 0), 0);
    CHECKST(NCryptIsAlgSupported(prov, L"ecdsa_p521", 0), 0);
    CHECKST(NCryptIsAlgSupported(prov, BCRYPT_SHA256_ALGORITHM, 0), NTE_NOT_SUPPORTED);
    CHECKST(NCryptIsAlgSupported(prov, BCRYPT_RSA_SIGN_ALGORITHM, 0), NTE_NOT_SUPPORTED);
    CHECKST(NCryptIsAlgSupported(prov, BCRYPT_RSA_ALGORITHM, 20), NTE_BAD_FLAGS);
    CHECKST(NCryptIsAlgSupported(prov, NULL, 0), RPC_NULL_REF);
    CHECKST(NCryptIsAlgSupported(0, BCRYPT_RSA_ALGORITHM, 0), NTE_INVALID_HANDLE);
    CHECKST(NCryptEnumAlgorithms(prov, 0, &count, &algs, 0), 0);
    int rsa = 0, dh = 0, ecdsa = 0;
    for (DWORD i = 0; i < count; i++) {
        if (!wcscmp(algs[i].pszName, L"RSA")) rsa = algs[i].dwClass == NCRYPT_ASYMMETRIC_ENCRYPTION_INTERFACE;
        if (!wcscmp(algs[i].pszName, L"DH")) dh = algs[i].dwClass == NCRYPT_SECRET_AGREEMENT_INTERFACE;
        if (!wcscmp(algs[i].pszName, L"ECDSA_P384")) ecdsa = algs[i].dwClass == NCRYPT_SIGNATURE_INTERFACE && algs[i].dwAlgOperations == NCRYPT_SIGNATURE_OPERATION;
    }
    CHECK(count >= 11 && rsa && dh && ecdsa);
    NCryptFreeBuffer(algs);
    CHECKST(NCryptEnumAlgorithms(prov, NCRYPT_SECRET_AGREEMENT_OPERATION, &count, &algs, 0), 0);
    for (DWORD i = 0; i < count; i++) CHECK(algs[i].dwAlgOperations & NCRYPT_SECRET_AGREEMENT_OPERATION);
    CHECK(count == 5);   /* DH, ECDH_P256/384/521, ECDH */
    NCryptFreeBuffer(algs);
    CHECKST(NCryptEnumAlgorithms(prov, NCRYPT_HASH_OPERATION, &count, &algs, 0), NTE_NOT_SUPPORTED);
    CHECKST(NCryptEnumAlgorithms(prov, 0x100, &count, &algs, 0), NTE_BAD_FLAGS);
    CHECKST(NCryptEnumAlgorithms(prov, 0, NULL, &algs, 0), RPC_NULL_REF);
    CHECKST(NCryptEnumAlgorithms(prov, 0, &count, &algs, 0x100), NTE_BAD_FLAGS);
    CHECKST(NCryptEnumAlgorithms(0, 0, &count, &algs, 0), NTE_INVALID_HANDLE);
    NCryptProviderName *pl = NULL;
    CHECKST(NCryptEnumStorageProviders(&count, &pl, 0), 0);
    CHECK(count >= 1 && pl && !wcscmp(pl[0].pszName, MS_KEY_STORAGE_PROVIDER));
    NCryptFreeBuffer(pl);
    CHECKST(NCryptEnumStorageProviders(NULL, &pl, 0), RPC_NULL_REF);
    CHECKST(NCryptEnumStorageProviders(&count, &pl, 0x100), NTE_BAD_FLAGS);
    /* CAPI keys as NCrypt keys */
    HCRYPTPROV cp = 0; HCRYPTKEY ck = 0;
    CHECK(CryptAcquireContextW(&cp, NULL, MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_VERIFYCONTEXT));
    CHECK(CryptGenKey(cp, AT_SIGNATURE, (1024 << 16) | CRYPT_EXPORTABLE, &ck));
    CHECKST(NCryptTranslateHandle(&p2, &key, cp, ck, AT_SIGNATURE, 0), 0);
    CHECK(p2 && key && NCryptIsKeyHandle(key));
    CHECK_DWORD(key, NCRYPT_LENGTH_PROPERTY, 1024);
    BYTE hash[32] = { 7 }, sig[128]; DWORD n;
    BCRYPT_PKCS1_PADDING_INFO pad = { BCRYPT_SHA256_ALGORITHM };
    CHECKST(NCryptSignHash(key, &pad, hash, 32, sig, sizeof sig, &n, NCRYPT_PAD_PKCS1_FLAG), 0);
    NCryptFreeObject(key); NCryptFreeObject(p2);
    CHECKST(NCryptTranslateHandle(NULL, &key, cp, ck, AT_SIGNATURE, 0), 0);
    NCryptFreeObject(key);
    CHECKST(NCryptTranslateHandle(NULL, NULL, cp, ck, AT_SIGNATURE, 0), RPC_NULL_REF);
    CHECKST(NCryptTranslateHandle(NULL, &key, cp, ck, AT_SIGNATURE, 0x100), NTE_BAD_FLAGS);
    CHECKST(NCryptTranslateHandle(NULL, &key, 0x1234, 0, AT_SIGNATURE, 0), NTE_INVALID_HANDLE);
    CHECKST(NCryptTranslateHandle(NULL, &key, cp, 0, AT_KEYEXCHANGE, 0), NTE_BAD_KEYSET);   /* no such key in the container */
    CryptDestroyKey(ck); CryptReleaseContext(cp, 0);
    /* NCryptKeyDerivation: the KSP has no KDF keys; NCryptNotifyChangeKey: no notifications */
    CHECKST(NCryptCreatePersistedKey(prov, &key, BCRYPT_RSA_ALGORITHM, NULL, 0, 0), 0);
    CHECKST(NCryptKeyDerivation(key, NULL, sig, sizeof sig, &n, 0), NTE_NOT_SUPPORTED);
    CHECKST(NCryptKeyDerivation(0, NULL, sig, sizeof sig, &n, 0), NTE_INVALID_HANDLE);
    NCryptFreeObject(key);
    HANDLE ev = NULL;
    CHECKST(NCryptNotifyChangeKey(prov, &ev, 0), NTE_BAD_FLAGS);
    CHECKST(NCryptNotifyChangeKey(0, &ev, NCRYPT_REGISTER_NOTIFY_FLAG), NTE_INVALID_HANDLE);
    NCryptFreeObject(prov);
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    test_properties();
    test_handles();
    test_operations();
    test_import_export();
    test_persisted();
    test_provider();
    printf(fails ? "NCRYPT FAILED (%d)\n" : "NCRYPT OK\n", fails);
    return fails != 0;
}
