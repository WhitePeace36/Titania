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
    CHECKST(NCryptSetProperty(key, NCRYPT_ECC_CURVE_NAME_PROPERTY, (BYTE *)L"bogus", sizeof L"bogus", 0), NTE_INVALID_PARAMETER);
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
    CHECKST(NCryptOpenStorageProvider(NULL, NULL, 0), NTE_INVALID_PARAMETER);
    CHECKST(NCryptOpenStorageProvider(&p2, MS_PLATFORM_CRYPTO_PROVIDER, 0), 0);   /* lightweight Proton-matching stub */
    CHECK(p2 != 0);
    CHECKST(NCryptFreeObject(p2), 0);
    p2 = 0;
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
    {
        NCRYPT_KEY_HANDLE aes_k = 0;
        CHECKST(NCryptCreatePersistedKey(prov, &aes_k, BCRYPT_AES_ALGORITHM, NULL, 0, 0), ERROR_SUCCESS);
        if (aes_k) NCryptFreeObject(aes_k);
    }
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
    /* Win11 26100 (Sweep Pack 77/78, b712d6ff): an unknown blob type is NTE_INVALID_PARAMETER, before the policy */
    CHECKST(NCryptExportKey(key, 0, L"NOSUCHBLOB", NULL, blob, sizeof blob, &n2, 0), NTE_INVALID_PARAMETER);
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
    CHECKST(NCryptImportKey(prov, 0, NCRYPT_PKCS8_PRIVATE_KEY_BLOB, NULL, &k2, blob, n / 2, 0), (SECURITY_STATUS)0x80092002); /* CRYPT_E_BAD_ENCODE (Win11 26100 p8s2 L468/L483) */
    /* PKCS#8 encrypted with a password, as .NET exports keys that only allow (non-plaintext) export
     * (bug: the parameters were ignored and the key went out in the clear) */
    static WCHAR pw[] = L"p4ssw\x00f6rd";
    /* the parameters as .NET passes them (CngHelpers.ExportPkcs8KeyBlob): an ANSI OID string and
     * CRYPT_PKCS12_PBE_PARAMS followed by the salt */
    static struct { int iIterations; ULONG cbSalt; BYTE salt[8]; } pbe = { 2000, 8, { 1, 2, 3, 4, 5, 6, 7, 8 } };
    static char oid3des[] = "1.2.840.113549.1.12.1.3";
    NCryptBuffer bufs[3] = { { sizeof pw, NCRYPTBUFFER_PKCS_SECRET, pw },
                             { sizeof oid3des, NCRYPTBUFFER_PKCS_ALG_OID, oid3des },
                             { sizeof pbe, NCRYPTBUFFER_PKCS_ALG_PARAM, &pbe } };
    NCryptBufferDesc desc = { NCRYPTBUFFER_VERSION, 3, bufs };
    v = NCRYPT_ALLOW_EXPORT_FLAG;
    CHECKST(NCryptSetProperty(key, NCRYPT_EXPORT_POLICY_PROPERTY, (BYTE *)&v, 4, 0), 0);
    CHECKST(NCryptExportKey(key, 0, NCRYPT_PKCS8_PRIVATE_KEY_BLOB, NULL, blob2, sizeof blob2, &n2, 0), NTE_NOT_SUPPORTED);
    CHECKST(NCryptExportKey(key, 0, NCRYPT_PKCS8_PRIVATE_KEY_BLOB, &desc, NULL, 0, &n2, 0), 0);
    CHECKST(NCryptExportKey(key, 0, NCRYPT_PKCS8_PRIVATE_KEY_BLOB, &desc, blob2, sizeof blob2, &n2, 0), 0);
    CHECK(n2 > 100 && blob2[0] == 0x30 && n2 != n);
    /* the blob is pbeWithSHAAnd3-KeyTripleDES-CBC with the caller's salt and 2000 iterations (bug: an
     * ANSI OID and CRYPT_PKCS12_PBE_PARAMS were refused with NTE_INVALID_PARAMETER) */
    {
        static const BYTE alg[] = { 0x06, 0x0a, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0c, 0x01, 0x03, 0x30, 0x0e, 0x04, 0x08, 1, 2, 3, 4, 5, 6, 7, 8, 0x02, 0x02, 0x07, 0xd0 };
        int found = 0;
        for (DWORD i = 0; i + sizeof alg <= n2; i++) if (!memcmp(blob2 + i, alg, sizeof alg)) found = 1;
        CHECK(found);
    }
    NCryptBufferDesc desc1 = { NCRYPTBUFFER_VERSION, 1, bufs };
    CHECKST(NCryptImportKey(prov, 0, NCRYPT_PKCS8_PRIVATE_KEY_BLOB, &desc1, &k2, blob2, n2, 0), 0);
    CHECKST(NCryptSignHash(k2, &pad, hash, 32, sig, sizeof sig, &v, NCRYPT_PAD_PKCS1_FLAG), 0);
    CHECKST(NCryptVerifySignature(key, &pad, hash, 32, sig, v, NCRYPT_PAD_PKCS1_FLAG), 0);
    NCryptFreeObject(k2);
    static WCHAR wrong[] = L"wrong";
    NCryptBuffer wb = { sizeof wrong, NCRYPTBUFFER_PKCS_SECRET, wrong };
    NCryptBufferDesc wdesc = { NCRYPTBUFFER_VERSION, 1, &wb };
    CHECKST(NCryptImportKey(prov, 0, NCRYPT_PKCS8_PRIVATE_KEY_BLOB, &wdesc, &k2, blob2, n2, 0), NTE_BAD_DATA);
    CHECKST(NCryptImportKey(prov, 0, NCRYPT_PKCS8_PRIVATE_KEY_BLOB, NULL, &k2, blob2, n2, 0), (SECURITY_STATUS)0x80092002);   /* encrypted, no password -> CRYPT_E_BAD_ENCODE (Win11 26100 p8s2 L503) */
    bufs[2].cbBuffer = 3;   /* broken PBE parameters */
    CHECKST(NCryptExportKey(key, 0, NCRYPT_PKCS8_PRIVATE_KEY_BLOB, &desc, blob2, sizeof blob2, &n2, 0), NTE_INVALID_PARAMETER);
    bufs[2].cbBuffer = sizeof pbe - 1;   /* the salt runs past the buffer */
    CHECKST(NCryptExportKey(key, 0, NCRYPT_PKCS8_PRIVATE_KEY_BLOB, &desc, blob2, sizeof blob2, &n2, 0), NTE_INVALID_PARAMETER);
    bufs[2].cbBuffer = sizeof pbe;
    pbe.cbSalt = 0xFFFFFFF8;   /* 8 + cbSalt wraps */
    CHECKST(NCryptExportKey(key, 0, NCRYPT_PKCS8_PRIVATE_KEY_BLOB, &desc, blob2, sizeof blob2, &n2, 0), NTE_INVALID_PARAMETER);
    pbe.cbSalt = 8; pbe.iIterations = 0;
    CHECKST(NCryptExportKey(key, 0, NCRYPT_PKCS8_PRIVATE_KEY_BLOB, &desc, blob2, sizeof blob2, &n2, 0), NTE_INVALID_PARAMETER);
    pbe.iIterations = -5;
    CHECKST(NCryptExportKey(key, 0, NCRYPT_PKCS8_PRIVATE_KEY_BLOB, &desc, blob2, sizeof blob2, &n2, 0), NTE_INVALID_PARAMETER);
    /* one iteration limit (600000, .NET's) for export and import (bug: export took up to 10,000,000, so the
     * KSP wrote blobs its own import refused) */
    pbe.iIterations = 600001;
    CHECKST(NCryptExportKey(key, 0, NCRYPT_PKCS8_PRIVATE_KEY_BLOB, &desc, blob2, sizeof blob2, &n2, 0), NTE_INVALID_PARAMETER);
    pbe.iIterations = 600000;
    CHECKST(NCryptExportKey(key, 0, NCRYPT_PKCS8_PRIVATE_KEY_BLOB, &desc, blob2, sizeof blob2, &n2, 0), 0);
    CHECKST(NCryptImportKey(prov, 0, NCRYPT_PKCS8_PRIVATE_KEY_BLOB, &desc1, &k2, blob2, n2, 0), 0);
    NCryptFreeObject(k2);
    pbe.iIterations = 2000;
    /* a password buffer above 64 KiB is refused (bug: no bound, a bogus huge cbBuffer ended in an
     * allocation abort) */
    {
        DWORD big = 64 * 1024 + 2;
        WCHAR *bp = (WCHAR *)malloc(big);
        for (DWORD i = 0; i < big / 2; i++) bp[i] = L'a';
        bp[big / 2 - 1] = 0;
        bufs[0].pvBuffer = bp; bufs[0].cbBuffer = big;
        CHECKST(NCryptExportKey(key, 0, NCRYPT_PKCS8_PRIVATE_KEY_BLOB, &desc, blob2, sizeof blob2, &n2, 0), NTE_INVALID_PARAMETER);
        CHECKST(NCryptImportKey(prov, 0, NCRYPT_PKCS8_PRIVATE_KEY_BLOB, &desc1, &k2, blob2, n2, 0), NTE_INVALID_PARAMETER);
        bufs[0].cbBuffer = 64 * 1024;   /* at the limit: taken */
        bp[big / 2 - 2] = 0;
        CHECKST(NCryptExportKey(key, 0, NCRYPT_PKCS8_PRIVATE_KEY_BLOB, &desc, blob2, sizeof blob2, &n2, 0), 0);
        CHECKST(NCryptImportKey(prov, 0, NCRYPT_PKCS8_PRIVATE_KEY_BLOB, &desc1, &k2, blob2, n2, 0), 0);
        NCryptFreeObject(k2);
        bufs[0].pvBuffer = pw; bufs[0].cbBuffer = sizeof pw;
        free(bp);
    }
    /* the DER PBEParameter form is not what the KSP takes */
    static BYTE pbe_der[] = { 0x30, 0x0e, 0x04, 0x08, 1, 2, 3, 4, 5, 6, 7, 8, 0x02, 0x02, 0x07, 0xd0 };
    bufs[2].pvBuffer = pbe_der; bufs[2].cbBuffer = sizeof pbe_der;
    CHECKST(NCryptExportKey(key, 0, NCRYPT_PKCS8_PRIVATE_KEY_BLOB, &desc, blob2, sizeof blob2, &n2, 0), NTE_INVALID_PARAMETER);
    bufs[2].pvBuffer = &pbe; bufs[2].cbBuffer = sizeof pbe;
    /* the OID: ANSI; a UTF-16 one or another scheme (PBES2) is not supported */
    bufs[1].pvBuffer = (void *)L"1.2.840.113549.1.12.1.3"; bufs[1].cbBuffer = sizeof L"1.2.840.113549.1.12.1.3";
    CHECKST(NCryptExportKey(key, 0, NCRYPT_PKCS8_PRIVATE_KEY_BLOB, &desc, blob2, sizeof blob2, &n2, 0), NTE_NOT_SUPPORTED);
    static char oid_pbes2[] = "1.2.840.113549.1.5.13", oid_junk[] = "1.2.x";
    bufs[1].pvBuffer = oid_pbes2; bufs[1].cbBuffer = sizeof oid_pbes2;
    CHECKST(NCryptExportKey(key, 0, NCRYPT_PKCS8_PRIVATE_KEY_BLOB, &desc, blob2, sizeof blob2, &n2, 0), NTE_NOT_SUPPORTED);
    bufs[1].pvBuffer = oid_junk; bufs[1].cbBuffer = sizeof oid_junk;
    CHECKST(NCryptExportKey(key, 0, NCRYPT_PKCS8_PRIVATE_KEY_BLOB, &desc, blob2, sizeof blob2, &n2, 0), NTE_NOT_SUPPORTED);
    bufs[1].pvBuffer = oid3des; bufs[1].cbBuffer = sizeof oid3des - 1;   /* without its NUL: still the OID */
    CHECKST(NCryptExportKey(key, 0, NCRYPT_PKCS8_PRIVATE_KEY_BLOB, &desc, blob2, sizeof blob2, &n2, 0), 0);
    bufs[1].cbBuffer = sizeof oid3des;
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
    CHECKST(NCryptImportKey(prov, 0, BCRYPT_ECCFULLPUBLIC_BLOB, NULL, &k2, blob, 40, 0), NTE_BUFFER_TOO_SMALL); /* Win11 26100 p8s2 L441/L496 */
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

/* ---- review fixes (topic 84): export policy over every private blob type, PKCS#8 algorithms and
 * iteration limits */
/* PKCS#8 keys of types the KSP does not have, encrypted PKCS#8 with large iteration counts (password "pw") */
static const BYTE p8_ed25519[] = {
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20, 0x62, 0x4c, 0xc9, 0xd3, 0x44, 0x2f, 0xd3, 0x83,
    0x51, 0xc8, 0xf4, 0x3f, 0x14, 0x4b, 0x64, 0xa1, 0xbc, 0x25, 0x92, 0xe9, 0xa1, 0x74, 0xc8, 0x9f, 0xf7, 0x01, 0xec, 0x5f, 0x2e, 0x99, 0x0e, 0x15,
};
static const BYTE p8_ed448[] = {
    0x30, 0x47, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x71, 0x04, 0x3b, 0x04, 0x39, 0xdc, 0xd8, 0xd8, 0xd6, 0xb9, 0xfd, 0x2b, 0x71,
    0xb8, 0xf8, 0x0e, 0xb4, 0x11, 0xc1, 0x5e, 0x39, 0x4f, 0x6a, 0xa0, 0xde, 0x75, 0x65, 0x66, 0x6e, 0xee, 0x17, 0xff, 0xb1, 0x0e, 0xa5, 0xc0, 0xac,
    0xdd, 0x15, 0x48, 0xe5, 0xf7, 0xb8, 0x09, 0xab, 0x04, 0xfa, 0x63, 0xb5, 0x35, 0xcc, 0x9d, 0x7b, 0xa3, 0x07, 0xa2, 0xf6, 0x5d, 0xbd, 0x92, 0xfd,
    0x61,
};
static const BYTE p8_x25519[] = {0x30,0x2e,0x02,0x01,0x00,0x30,0x05,0x06,0x03,0x2b,0x65,0x6e,0x04,0x22,0x04,0x20,0x38,0x3f,0x40,0x98,0x4a,0xc6,0x54,0xd7,0x30,0xfd,0xe1,0xdf,0xeb,0xf1,0xc0,0x7d,0xfd,0x37,0x1b,0x49,0xd7,0x4c,0x86,0xc1,0x3d,0x1d,0x1a,0xa1,0xcb,0xd6,0xc3,0x75};
static const BYTE p8_x448[] = {
    0x30, 0x46, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6f, 0x04, 0x3a, 0x04, 0x38, 0x14, 0x3c, 0x96, 0x55, 0xe4, 0x8b, 0xd6, 0xcb,
    0x3c, 0xdf, 0x38, 0x78, 0x33, 0xc4, 0x4c, 0x99, 0xf3, 0x9c, 0x43, 0x43, 0xd2, 0xae, 0x7f, 0x2a, 0xfc, 0xc2, 0xc0, 0x15, 0x2e, 0xdd, 0xfc, 0x85,
    0xcf, 0x2d, 0x15, 0x02, 0x68, 0xab, 0xc0, 0xb0, 0xd4, 0x07, 0xc3, 0x52, 0x60, 0x3a, 0xe4, 0xa0, 0x8b, 0xf7, 0x31, 0xee, 0x7e, 0xd2, 0x23, 0xcf,
};
static const BYTE p8_slhdsa[] = {
    0x30, 0x52, 0x02, 0x01, 0x00, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x14, 0x04, 0x40, 0x09, 0x0f, 0x6b, 0x3c,
    0x66, 0xb3, 0x6c, 0xb9, 0x05, 0x6f, 0xa0, 0x8a, 0xf5, 0x21, 0xb2, 0x23, 0xdb, 0x89, 0x11, 0xd5, 0xb9, 0x29, 0xb1, 0x09, 0x39, 0x53, 0x6d, 0xe9,
    0x52, 0x21, 0x74, 0x3a, 0x36, 0xcb, 0xad, 0x07, 0xad, 0x13, 0x81, 0x0a, 0xf4, 0xfd, 0x63, 0x29, 0xa3, 0xa5, 0xa2, 0xad, 0x37, 0x42, 0x70, 0xf0,
    0xfa, 0xc7, 0x48, 0x53, 0x09, 0x08, 0x74, 0x0d, 0x5b, 0x48, 0xe8, 0x79,
};
static const BYTE p8_sect233k1[] = {
    0x30, 0x7d, 0x02, 0x01, 0x00, 0x30, 0x10, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x1a, 0x04,
    0x66, 0x30, 0x64, 0x02, 0x01, 0x01, 0x04, 0x1d, 0x30, 0x53, 0x42, 0x68, 0xe3, 0x1a, 0xb9, 0x74, 0x5f, 0x0a, 0x08, 0xd1, 0xcb, 0x12, 0x0f, 0xfb,
    0x49, 0x81, 0x5a, 0x30, 0xb6, 0x33, 0x68, 0xb0, 0xfe, 0x2b, 0xba, 0x4e, 0x68, 0xa1, 0x40, 0x03, 0x3e, 0x00, 0x04, 0x01, 0x6d, 0xad, 0x1e, 0xb8,
    0x83, 0xb5, 0xb5, 0x22, 0xe5, 0x16, 0xf0, 0x6d, 0x6a, 0xc5, 0xe0, 0xbc, 0xf2, 0x22, 0x06, 0x38, 0xa3, 0xc0, 0x12, 0x00, 0xc1, 0xdf, 0x9c, 0x28,
    0x0e, 0x00, 0xde, 0xaf, 0xcb, 0x91, 0x67, 0x68, 0x41, 0x31, 0xe1, 0x98, 0x38, 0x3c, 0xef, 0x06, 0xbf, 0x42, 0x72, 0x04, 0x10, 0x0c, 0xef, 0x22,
    0x2a, 0x4b, 0x09, 0xbe, 0xc5, 0x87, 0x06,
};
static const BYTE p8_sm2[] = {
    0x30, 0x81, 0x87, 0x02, 0x01, 0x00, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x81, 0x1c, 0xcf, 0x55,
    0x01, 0x82, 0x2d, 0x04, 0x6d, 0x30, 0x6b, 0x02, 0x01, 0x01, 0x04, 0x20, 0xe1, 0x63, 0x4f, 0xeb, 0x45, 0x35, 0x06, 0xc2, 0x9d, 0x89, 0x6c, 0xb7,
    0xcd, 0x55, 0xa3, 0xbc, 0xac, 0xd8, 0x26, 0xa9, 0xeb, 0x67, 0x6e, 0xbc, 0x1e, 0x35, 0x37, 0xa2, 0xac, 0xa4, 0xf4, 0x5c, 0xa1, 0x44, 0x03, 0x42,
    0x00, 0x04, 0x62, 0xb9, 0x19, 0x42, 0x92, 0x67, 0xd8, 0xe7, 0x4a, 0x89, 0x73, 0x50, 0x0b, 0x9c, 0x75, 0xcd, 0x33, 0x6b, 0xf3, 0xaf, 0xba, 0xf8,
    0xe0, 0x8a, 0x50, 0xea, 0x69, 0x8b, 0xe3, 0x9c, 0x80, 0xc2, 0xd4, 0x72, 0x5b, 0xbc, 0x85, 0xfb, 0xbd, 0x88, 0x8c, 0x21, 0x63, 0xe2, 0xad, 0x69,
    0xc9, 0xaa, 0x30, 0x9f, 0x41, 0x98, 0x91, 0x20, 0xd8, 0x02, 0x08, 0x5b, 0x0a, 0x9b, 0x30, 0x1d, 0x5b, 0xe1,
};
static const BYTE p8_rsapss[] = {
    0x30, 0x82, 0x02, 0x74, 0x02, 0x01, 0x00, 0x30, 0x0b, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a, 0x04, 0x82, 0x02, 0x60,
    0x30, 0x82, 0x02, 0x5c, 0x02, 0x01, 0x00, 0x02, 0x81, 0x81, 0x00, 0xbc, 0x20, 0x9c, 0x89, 0xa2, 0x56, 0xec, 0xcc, 0xf3, 0xef, 0xb9, 0xf2, 0x30,
    0x00, 0x4c, 0xb9, 0x45, 0xd7, 0x6d, 0x4c, 0xd6, 0x88, 0x3c, 0xed, 0x2c, 0xfd, 0x7e, 0x45, 0xf6, 0x63, 0xb4, 0xd1, 0x71, 0x7e, 0xb9, 0x1c, 0x0c,
    0xd8, 0xc4, 0x88, 0x96, 0xd8, 0x13, 0x98, 0x41, 0x71, 0xbd, 0x81, 0x30, 0x98, 0xe4, 0x44, 0x5a, 0x74, 0xf4, 0xb0, 0xdd, 0x65, 0xb4, 0x6a, 0x0b,
    0xbb, 0x31, 0x50, 0x34, 0x8b, 0xc4, 0xf4, 0xe7, 0xb3, 0xfd, 0x99, 0x27, 0x73, 0xb6, 0xa6, 0xb8, 0xea, 0x3d, 0x43, 0x52, 0x03, 0x21, 0xb5, 0x63,
    0x39, 0xc6, 0x90, 0xaf, 0xbe, 0x76, 0x30, 0x46, 0x9b, 0x07, 0x1f, 0x90, 0x64, 0xdb, 0x0d, 0xc6, 0xe4, 0x19, 0xaf, 0xd5, 0x84, 0x60, 0x8e, 0xcf,
    0x5a, 0xa3, 0x1c, 0x6e, 0xd2, 0x4f, 0x9f, 0x91, 0xad, 0xf5, 0xf2, 0x77, 0x8d, 0x7a, 0x21, 0x22, 0xad, 0xc3, 0x91, 0x02, 0x03, 0x01, 0x00, 0x01,
    0x02, 0x81, 0x80, 0x42, 0xf0, 0xf7, 0xc2, 0xa1, 0xd9, 0x7c, 0x79, 0x91, 0x73, 0x84, 0x1f, 0x01, 0xa5, 0x99, 0xa7, 0x73, 0x8a, 0xac, 0x81, 0xe2,
    0xf4, 0xa7, 0x79, 0x5d, 0xc0, 0xf5, 0xe5, 0xbf, 0x3e, 0xcb, 0x60, 0x9b, 0x9a, 0x14, 0x14, 0x3f, 0x1e, 0x03, 0x10, 0xf7, 0x5b, 0xfb, 0xdc, 0xf9,
    0xac, 0x97, 0x5a, 0x19, 0x08, 0xce, 0x70, 0xe4, 0x1f, 0x29, 0xd2, 0xa5, 0x75, 0x43, 0x35, 0x58, 0xe7, 0x4b, 0x2c, 0x3a, 0xc9, 0x62, 0x1c, 0x5a,
    0x74, 0x33, 0x21, 0xb0, 0x07, 0xf8, 0xa1, 0x0e, 0xba, 0x07, 0x8d, 0x1a, 0xb1, 0x7e, 0x8f, 0xf1, 0xd9, 0x89, 0x74, 0xdb, 0x05, 0x2b, 0xb6, 0x4e,
    0x89, 0x66, 0x9b, 0x5f, 0xce, 0x94, 0x64, 0x34, 0x55, 0x42, 0x5c, 0x75, 0x34, 0x73, 0xe7, 0x33, 0x08, 0x3d, 0x82, 0x15, 0x8d, 0x78, 0x1d, 0xa7,
    0xcb, 0xba, 0x2b, 0x51, 0xc8, 0xbd, 0xc2, 0x74, 0x2d, 0x6a, 0x81, 0x02, 0x41, 0x00, 0xe1, 0x8c, 0x3d, 0x95, 0x03, 0xfe, 0x0b, 0x50, 0xd6, 0x6c,
    0x20, 0x6b, 0x76, 0xf9, 0x9f, 0x80, 0xce, 0x75, 0x5d, 0x03, 0x55, 0xa4, 0x0a, 0xdd, 0xfd, 0x77, 0xc9, 0x46, 0xb2, 0x66, 0x57, 0xcc, 0x19, 0xcf,
    0x10, 0xe1, 0x12, 0x92, 0x87, 0x38, 0x86, 0xe2, 0x0a, 0xaf, 0x07, 0xd0, 0x26, 0x05, 0xfc, 0xcd, 0xfd, 0x74, 0xa2, 0xcd, 0xaa, 0x0f, 0x6e, 0x3d,
    0x28, 0x4a, 0xa9, 0xe0, 0x4e, 0x5d, 0x02, 0x41, 0x00, 0xd5, 0x86, 0xfb, 0xd9, 0xd2, 0xd7, 0xc8, 0xc4, 0x1c, 0x3b, 0x0b, 0x05, 0xde, 0x7d, 0xf0,
    0xac, 0x45, 0x37, 0x40, 0x11, 0xaf, 0xaf, 0xf4, 0x9f, 0xc3, 0xfe, 0x69, 0x83, 0xdb, 0x58, 0x32, 0x37, 0x33, 0xbb, 0x3e, 0x55, 0x01, 0xac, 0x64,
    0xde, 0x26, 0xaa, 0x50, 0xa7, 0x0e, 0xf2, 0x33, 0x34, 0x45, 0x68, 0x8d, 0x0f, 0xcc, 0x15, 0x68, 0x2d, 0x06, 0xcf, 0x67, 0x0e, 0x37, 0xa3, 0xee,
    0xc5, 0x02, 0x41, 0x00, 0xa1, 0xc4, 0x0f, 0xb6, 0xfc, 0xf2, 0x0b, 0xf3, 0xa2, 0x96, 0x52, 0x7a, 0x41, 0x0e, 0xb0, 0x13, 0x96, 0x00, 0x1f, 0x01,
    0xf1, 0x3e, 0x82, 0x7c, 0xcc, 0xfa, 0x48, 0xe5, 0xe7, 0xb5, 0xf7, 0x6a, 0x6f, 0x68, 0x4f, 0xd6, 0xdd, 0x97, 0x32, 0x5c, 0x9c, 0x81, 0x2a, 0xe0,
    0x76, 0x5e, 0x17, 0xa7, 0x5b, 0xb5, 0xf1, 0xfe, 0xe1, 0x75, 0x58, 0x6f, 0x50, 0xc5, 0x94, 0x4c, 0x58, 0xa2, 0x84, 0x11, 0x02, 0x40, 0x25, 0xeb,
    0xd6, 0x18, 0x86, 0x38, 0x6a, 0x60, 0x61, 0xbf, 0x1e, 0xa3, 0x09, 0x33, 0x86, 0xa5, 0xa1, 0x99, 0x41, 0x58, 0xa2, 0xc1, 0xf6, 0x08, 0xd5, 0xae,
    0xfe, 0x20, 0x3b, 0xb9, 0x3b, 0x19, 0xd0, 0xa7, 0x25, 0x57, 0xc5, 0x77, 0x4f, 0x66, 0xa0, 0xa9, 0x48, 0xaf, 0x92, 0x98, 0xf2, 0xfd, 0x0a, 0x82,
    0x99, 0xe2, 0xbf, 0x54, 0xe1, 0xee, 0x75, 0x32, 0x2a, 0x54, 0x3d, 0x0f, 0x71, 0x1d, 0x02, 0x40, 0x22, 0x0d, 0x99, 0xcb, 0xe3, 0x59, 0x22, 0x88,
    0x0d, 0x8a, 0xc8, 0x15, 0xe0, 0xfd, 0x0d, 0x1f, 0xb0, 0xa9, 0xbe, 0x7d, 0xed, 0x07, 0x67, 0xc2, 0xb0, 0x83, 0xe9, 0x9c, 0x0e, 0x2e, 0xe1, 0x37,
    0xc9, 0x40, 0xb2, 0x58, 0x2f, 0xc2, 0x9d, 0x5d, 0x03, 0x50, 0x91, 0x86, 0xe1, 0x42, 0x28, 0xd5, 0x65, 0x11, 0xbd, 0x74, 0x36, 0xa1, 0xef, 0x5c,
    0x48, 0xe2, 0xfd, 0x5c, 0xfc, 0x23, 0xae, 0xec,
};
static const BYTE p8_p224[] = {
    0x30, 0x78, 0x02, 0x01, 0x00, 0x30, 0x10, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x21, 0x04,
    0x61, 0x30, 0x5f, 0x02, 0x01, 0x01, 0x04, 0x1c, 0x56, 0xbf, 0x49, 0x04, 0x01, 0x42, 0x93, 0xdf, 0x9b, 0xe0, 0xa7, 0x10, 0x24, 0x38, 0xa5, 0x34,
    0xec, 0x75, 0xa8, 0xf4, 0x6c, 0x8c, 0xf9, 0xec, 0xa5, 0x6d, 0x89, 0x69, 0xa1, 0x3c, 0x03, 0x3a, 0x00, 0x04, 0x0c, 0x33, 0xb1, 0x5d, 0x66, 0x7c,
    0x1b, 0x5e, 0x87, 0xb9, 0xe5, 0xcf, 0xed, 0x29, 0x35, 0x4a, 0x58, 0xc5, 0xce, 0x24, 0xcf, 0x55, 0xbf, 0xb8, 0x27, 0x42, 0x57, 0xdd, 0xff, 0x54,
    0x02, 0x4f, 0xc0, 0x35, 0xaa, 0xe2, 0x3e, 0x0e, 0xb9, 0x77, 0x61, 0xe5, 0xf6, 0x0b, 0xed, 0x1c, 0x58, 0x59, 0x92, 0xc3, 0xb8, 0x75, 0x20, 0x7b,
    0x39, 0x61,
};
static const BYTE enc_pbes2_600001[] = {
    0x30, 0x81, 0xf5, 0x30, 0x60, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0d, 0x30, 0x53, 0x30, 0x32, 0x06, 0x09, 0x2a, 0x86,
    0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0c, 0x30, 0x25, 0x04, 0x10, 0xe3, 0x3e, 0x94, 0x37, 0x4e, 0x21, 0xd7, 0x59, 0x18, 0xe9, 0x63, 0x93, 0xff,
    0x19, 0xf2, 0xfa, 0x02, 0x03, 0x09, 0x27, 0xc1, 0x30, 0x0c, 0x06, 0x08, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x09, 0x05, 0x00, 0x30, 0x1d,
    0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x02, 0x04, 0x10, 0x8a, 0x4a, 0x55, 0x7a, 0x3d, 0x22, 0xbc, 0xb1, 0xe7, 0x90, 0xc6,
    0x2f, 0x1e, 0xd2, 0x71, 0x67, 0x04, 0x81, 0x90, 0x9e, 0x47, 0x1a, 0x25, 0x0a, 0x86, 0x6d, 0x15, 0xdf, 0x4d, 0x7b, 0xc2, 0xb2, 0x45, 0xc7, 0xc7,
    0xea, 0x80, 0x42, 0xce, 0x72, 0x02, 0xad, 0x00, 0x16, 0xcd, 0x08, 0x60, 0xba, 0x26, 0x79, 0x1f, 0xc8, 0xf4, 0x23, 0xcb, 0x71, 0xcd, 0x73, 0x32,
    0x1b, 0xbd, 0x2b, 0x30, 0x65, 0x12, 0x4e, 0x34, 0x96, 0xd1, 0xb0, 0xeb, 0xd4, 0xc5, 0x3c, 0x64, 0x6c, 0x08, 0xa5, 0x78, 0x92, 0x49, 0x46, 0x23,
    0x31, 0x82, 0xc9, 0xa0, 0xa7, 0xf1, 0x36, 0x1d, 0x41, 0xd9, 0x50, 0x77, 0x91, 0xf5, 0x91, 0xb7, 0x7f, 0x39, 0x3a, 0xf9, 0x14, 0xd9, 0xf4, 0x92,
    0x5d, 0x4c, 0xca, 0xa2, 0xf1, 0xec, 0xf9, 0x72, 0xef, 0xf1, 0x38, 0x5b, 0xb6, 0x36, 0x5d, 0xfc, 0x1a, 0xfb, 0x89, 0x8d, 0x12, 0x71, 0xcb, 0xc5,
    0xbb, 0x5e, 0xb1, 0xa2, 0x05, 0xd3, 0x7e, 0x0e, 0x36, 0xcc, 0x7a, 0x93, 0xa3, 0x81, 0x50, 0xf0, 0x2f, 0x4f, 0x13, 0x96, 0xba, 0x12, 0x07, 0x63,
    0x22, 0xd1, 0x1a, 0x73, 0xd7, 0xe1, 0x68, 0x2e,
};
static const BYTE enc_pbes2_600000[] = {
    0x30, 0x81, 0xf5, 0x30, 0x60, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0d, 0x30, 0x53, 0x30, 0x32, 0x06, 0x09, 0x2a, 0x86,
    0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0c, 0x30, 0x25, 0x04, 0x10, 0xfb, 0x0e, 0x6a, 0x77, 0x30, 0x74, 0xb7, 0x84, 0xdd, 0x15, 0x7e, 0x13, 0x27,
    0x4e, 0x6c, 0xdb, 0x02, 0x03, 0x09, 0x27, 0xc0, 0x30, 0x0c, 0x06, 0x08, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x09, 0x05, 0x00, 0x30, 0x1d,
    0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x02, 0x04, 0x10, 0x03, 0x28, 0xb6, 0x3c, 0xb1, 0x48, 0xf2, 0x91, 0x13, 0xf9, 0xdc,
    0xad, 0x8c, 0xd9, 0x4a, 0x51, 0x04, 0x81, 0x90, 0x60, 0x4d, 0x17, 0xa9, 0x56, 0xa0, 0x9f, 0x5d, 0x45, 0xf0, 0xaa, 0x44, 0x13, 0x59, 0x89, 0x95,
    0xad, 0x0b, 0x57, 0x40, 0x6c, 0x37, 0x4f, 0x78, 0x22, 0xed, 0x92, 0xf6, 0x5a, 0x16, 0xd0, 0x10, 0x52, 0x7a, 0x6b, 0x26, 0x3e, 0x19, 0xfd, 0xfd,
    0xa7, 0x72, 0x34, 0x81, 0x12, 0x4d, 0x28, 0x78, 0xf2, 0xe1, 0xfa, 0x66, 0xa4, 0x7f, 0xb7, 0x2a, 0x8a, 0x76, 0x30, 0xdb, 0x1e, 0x6a, 0xb6, 0x94,
    0xfa, 0xb0, 0x87, 0xe7, 0x5e, 0x17, 0x09, 0xca, 0xd8, 0x37, 0xc3, 0x59, 0x04, 0xd1, 0x13, 0xae, 0x53, 0x54, 0xe3, 0x7e, 0x24, 0x91, 0xd9, 0xbc,
    0x08, 0x16, 0x92, 0xab, 0x85, 0xcb, 0x3f, 0x50, 0x24, 0x88, 0xef, 0x06, 0x91, 0xfc, 0xc3, 0x05, 0x8d, 0x31, 0x3a, 0x80, 0x4a, 0xa7, 0xf4, 0xf9,
    0xf4, 0xb3, 0x0e, 0xc2, 0x9f, 0x4e, 0xd0, 0x81, 0xcf, 0xe6, 0x47, 0xc0, 0x05, 0xbb, 0x67, 0x25, 0x2a, 0xec, 0x2c, 0xd1, 0x8c, 0xcf, 0xc4, 0xb2,
    0xf8, 0x04, 0xb4, 0x69, 0x1e, 0xa4, 0x7a, 0xfb,
};
static const BYTE enc_p12_600001[] = {
    0x30, 0x81, 0xb2, 0x30, 0x1d, 0x06, 0x0a, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0c, 0x01, 0x03, 0x30, 0x0f, 0x04, 0x08, 0x4c, 0x55, 0xb1,
    0x4d, 0xfb, 0xc0, 0xd2, 0xae, 0x02, 0x03, 0x09, 0x27, 0xc1, 0x04, 0x81, 0x90, 0x6c, 0x33, 0x2d, 0x56, 0xfc, 0x95, 0x0d, 0xc5, 0x35, 0xc7, 0xf0,
    0xc6, 0xbd, 0x51, 0x87, 0xba, 0x72, 0xae, 0x06, 0x85, 0x95, 0x05, 0x1b, 0x72, 0x6b, 0x63, 0xf3, 0xbe, 0x75, 0xb4, 0x29, 0x83, 0x08, 0x75, 0x34,
    0x48, 0xac, 0x79, 0x80, 0x2a, 0x2d, 0x1f, 0xdd, 0x68, 0x1b, 0x2e, 0xa1, 0x8a, 0xb9, 0x2a, 0x89, 0xc1, 0xc7, 0x18, 0x38, 0xc8, 0x6b, 0x65, 0xcf,
    0x58, 0x67, 0x7b, 0x01, 0x3a, 0x2d, 0x26, 0xcd, 0xb1, 0xfe, 0x80, 0xf7, 0xfe, 0xda, 0x56, 0x27, 0x76, 0xd7, 0x00, 0xc2, 0xc9, 0xc0, 0x9c, 0x59,
    0xae, 0x69, 0x82, 0x14, 0x11, 0x91, 0x66, 0xe6, 0x6e, 0xa4, 0x71, 0x46, 0xbb, 0x04, 0xe9, 0x3a, 0x20, 0xcf, 0x99, 0x58, 0x6a, 0xc3, 0x1f, 0x11,
    0x42, 0x30, 0x32, 0xe0, 0xa5, 0x84, 0xf6, 0xe0, 0xd0, 0x03, 0x5d, 0x2f, 0xea, 0xdd, 0xf8, 0x43, 0x6b, 0x18, 0xf9, 0xfb, 0x20, 0x11, 0x07, 0xfd,
    0x1a, 0xda, 0xc9, 0x8d, 0xb7, 0x9c, 0x3f, 0x71, 0x92, 0x70, 0x4c, 0xb7, 0xf6,
};
static const BYTE enc_scrypt[] = {
    0x30, 0x81, 0xec, 0x30, 0x57, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0d, 0x30, 0x4a, 0x30, 0x29, 0x06, 0x09, 0x2b, 0x06,
    0x01, 0x04, 0x01, 0xda, 0x47, 0x04, 0x0b, 0x30, 0x1c, 0x04, 0x10, 0x16, 0x8c, 0x23, 0x30, 0x75, 0x8b, 0x0e, 0x5e, 0x7f, 0xb2, 0xe0, 0xf0, 0xa3,
    0x69, 0x59, 0xbc, 0x02, 0x02, 0x40, 0x00, 0x02, 0x01, 0x08, 0x02, 0x01, 0x01, 0x30, 0x1d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04,
    0x01, 0x2a, 0x04, 0x10, 0xbe, 0xbe, 0xdd, 0x8e, 0x01, 0xa7, 0x32, 0x29, 0xca, 0x58, 0x96, 0x55, 0xf5, 0xdf, 0x5f, 0x72, 0x04, 0x81, 0x90, 0x9d,
    0x3a, 0x40, 0x00, 0xe6, 0xf0, 0x2f, 0x25, 0x86, 0x8b, 0x5c, 0x06, 0x38, 0x30, 0x1d, 0x2a, 0x01, 0x1b, 0x1b, 0x03, 0xd8, 0x39, 0xf8, 0x50, 0xe2,
    0xed, 0xfc, 0x9a, 0xd3, 0xf9, 0x13, 0xf9, 0xe3, 0x45, 0xa3, 0xc9, 0xec, 0xb9, 0xb0, 0xc4, 0x98, 0xea, 0x89, 0x36, 0x9d, 0x75, 0xdc, 0x2d, 0xa4,
    0x27, 0x02, 0x62, 0x99, 0x10, 0xd9, 0xbf, 0x2f, 0xff, 0xbd, 0xe2, 0x37, 0xc0, 0x96, 0xa8, 0xb5, 0xdf, 0xeb, 0x73, 0xe6, 0x6f, 0xc6, 0x32, 0x79,
    0xfa, 0x3d, 0x51, 0x5c, 0xe7, 0x3a, 0x92, 0xbd, 0x2d, 0x49, 0x4d, 0xaa, 0x80, 0xfa, 0x47, 0x32, 0xf6, 0x05, 0x8c, 0x90, 0xfb, 0xda, 0x5a, 0x95,
    0xff, 0xe7, 0xfd, 0x79, 0x86, 0xc5, 0x72, 0x19, 0x6c, 0xaf, 0x10, 0x1a, 0x6e, 0x59, 0xd0, 0x21, 0x99, 0xd0, 0x1a, 0x27, 0x6f, 0xea, 0x4d, 0x27,
    0xa4, 0xa7, 0x99, 0x4b, 0x65, 0xe2, 0x74, 0x3a, 0x80, 0xa4, 0x4e, 0x92, 0xfd, 0x1f, 0xcf, 0xa2, 0x45, 0x04, 0x83, 0x77, 0x84, 0xa4, 0x88,
};

static void test_export_policy_types(void)
{
    /* every private blob type honours Export Policy 0, for every algorithm (bug: the list of private
     * types held the SDK macro names LEGACY_DSA_PRIVATE_BLOB etc., so CAPIDSAPRIVATEBLOB and
     * V2CAPIDSAPRIVATEBLOB exported a DSA private key despite policy 0) */
    static const WCHAR *const algs[] = { BCRYPT_RSA_ALGORITHM, BCRYPT_DSA_ALGORITHM, BCRYPT_ECDSA_P256_ALGORITHM, BCRYPT_ECDH_P384_ALGORITHM, BCRYPT_DH_ALGORITHM };
    static const WCHAR *const types[] = { BCRYPT_PRIVATE_KEY_BLOB, BCRYPT_RSAPRIVATE_BLOB, BCRYPT_RSAFULLPRIVATE_BLOB, BCRYPT_ECCPRIVATE_BLOB,
                                          BCRYPT_ECCFULLPRIVATE_BLOB, BCRYPT_DH_PRIVATE_BLOB, BCRYPT_DSA_PRIVATE_BLOB, LEGACY_RSAPRIVATE_BLOB,
                                          LEGACY_DSA_PRIVATE_BLOB, LEGACY_DSA_V2_PRIVATE_BLOB, LEGACY_DH_PRIVATE_BLOB, NCRYPT_PKCS8_PRIVATE_KEY_BLOB,
                                          L"privateblob", L"capidsaprivateblob", L"NOSUCHPRIVATEBLOB" };
    NCRYPT_PROV_HANDLE prov = open_prov();
    BYTE b[4096];
    for (int i = 0; i < (int)(sizeof algs / sizeof *algs); i++) {
        NCRYPT_KEY_HANDLE key = 0;
        CHECKST(NCryptCreatePersistedKey(prov, &key, algs[i], NULL, 0, 0), 0);
        CHECKST(NCryptFinalizeKey(key, 0), 0);
        CHECK_DWORD(key, NCRYPT_EXPORT_POLICY_PROPERTY, 0);
        for (int t = 0; t < (int)(sizeof types / sizeof *types); t++) {
            DWORD n = 0xdeadbeef;
            memset(b, 0xcc, 64);
            SECURITY_STATUS st = NCryptExportKey(key, 0, types[t], NULL, b, sizeof b, &n, 0);
            /* Win11 26100 (Sweep Pack 77/78, b712d6ff): the unknown type is NTE_INVALID_PARAMETER, before the policy */
            SECURITY_STATUS want = t == (int)(sizeof types / sizeof *types) - 1 ? NTE_INVALID_PARAMETER : NTE_NOT_SUPPORTED;
            if (st != want || b[8] != 0xcc) { printf("FAIL: %ls key, policy 0, export %ls -> %#lx\n", algs[i], types[t], (unsigned long)st); fails++; }
        }
        /* public blobs need no policy */
        DWORD n;
        CHECKST(NCryptExportKey(key, 0, BCRYPT_PUBLIC_KEY_BLOB, NULL, b, sizeof b, &n, 0), 0);
        if (i == 1) {
            /* with plaintext export the DSA key gives its CAPI blobs (the policy was what refused them) */
            DWORD v = NCRYPT_ALLOW_PLAINTEXT_EXPORT_FLAG;
            CHECKST(NCryptSetProperty(key, NCRYPT_EXPORT_POLICY_PROPERTY, (BYTE *)&v, 4, 0), 0);
            CHECKST(NCryptExportKey(key, 0, LEGACY_DSA_V2_PRIVATE_BLOB, NULL, b, sizeof b, &n, 0), 0);
            CHECK(n > 100 && b[0] == PRIVATEKEYBLOB);
            CHECKST(NCryptExportKey(key, 0, LEGACY_DSA_PRIVATE_BLOB, NULL, b, sizeof b, &n, 0), 0);
            CHECK(n > 100 && b[0] == PRIVATEKEYBLOB);
            /* NCRYPT_ALLOW_EXPORT_FLAG alone is no plaintext export */
            v = NCRYPT_ALLOW_EXPORT_FLAG;
            CHECKST(NCryptSetProperty(key, NCRYPT_EXPORT_POLICY_PROPERTY, (BYTE *)&v, 4, 0), 0);
            CHECKST(NCryptExportKey(key, 0, LEGACY_DSA_V2_PRIVATE_BLOB, NULL, b, sizeof b, &n, 0), NTE_NOT_SUPPORTED);
        }
        NCryptFreeObject(key);
    }
    /* a public key has no private blob whatever its policy */
    NCRYPT_KEY_HANDLE pub = 0;
    CHECKST(NCryptImportKey(prov, 0, BCRYPT_RSAPUBLIC_BLOB, NULL, &pub, rsa_pub, sizeof rsa_pub, 0), 0);
    DWORD v = NCRYPT_ALLOW_PLAINTEXT_EXPORT_FLAG, n;
    CHECKST(NCryptSetProperty(pub, NCRYPT_EXPORT_POLICY_PROPERTY, (BYTE *)&v, 4, 0), 0);
    CHECKST(NCryptExportKey(pub, 0, LEGACY_RSAPRIVATE_BLOB, NULL, b, sizeof b, &n, 0), NTE_BAD_KEY_STATE);
    CHECKST(NCryptExportKey(pub, 0, LEGACY_RSAPUBLIC_BLOB, NULL, b, sizeof b, &n, 0), 0);
    NCryptFreeObject(pub);
    NCryptFreeObject(prov);
}
static void test_pkcs8_algorithms(void)
{
    /* PKCS#8 keys the KSP has no algorithm for are refused (bug: anything not RSA/DSA/DH imported as
     * "ECDSA": Ed25519, Ed448, X448, SLH-DSA, SM2 and binary-curve keys; SM2 then signed as ECDSA) */
    static const struct { const char *name; const BYTE *d; DWORD n; } bad[] = {
        { "Ed25519", p8_ed25519, sizeof p8_ed25519 }, { "Ed448", p8_ed448, sizeof p8_ed448 }, { "X448", p8_x448, sizeof p8_x448 },
        { "SLH-DSA", p8_slhdsa, sizeof p8_slhdsa }, { "sect233k1", p8_sect233k1, sizeof p8_sect233k1 }, { "SM2", p8_sm2, sizeof p8_sm2 },
        { "RSA-PSS", p8_rsapss, sizeof p8_rsapss },
        /* review 84 R2: id-X25519 imported as a generic ECDH key; Windows' KSP has no PKCS#8 form for curve25519 */
        { "X25519", p8_x25519, sizeof p8_x25519 },
    };
    NCRYPT_PROV_HANDLE prov = open_prov();
    NCRYPT_KEY_HANDLE key;
    for (int i = 0; i < (int)(sizeof bad / sizeof *bad); i++) {
        key = (NCRYPT_KEY_HANDLE)0xdead;
        SECURITY_STATUS st = NCryptImportKey(prov, 0, NCRYPT_PKCS8_PRIVATE_KEY_BLOB, NULL, &key, (BYTE *)bad[i].d, bad[i].n, 0);
        if (st != NTE_NOT_SUPPORTED) { printf("FAIL: PKCS#8 %s -> %#lx\n", bad[i].name, (unsigned long)st); fails++; if (!st) NCryptFreeObject(key); }
    }
    /* a prime curve of the curve table is an ECDSA key on that curve */
    CHECKST(NCryptImportKey(prov, 0, NCRYPT_PKCS8_PRIVATE_KEY_BLOB, NULL, &key, (BYTE *)p8_p224, sizeof p8_p224, 0), 0);
    CHECK(get_wstr(key, NCRYPT_ALGORITHM_PROPERTY, L"ECDSA") && get_wstr(key, NCRYPT_ECC_CURVE_NAME_PROPERTY, L"nistP224"));
    CHECK_DWORD(key, NCRYPT_LENGTH_PROPERTY, 224);
    NCryptFreeObject(key);
    /* a curve25519 ECDH key does not export as PKCS#8 either (it did, as id-X25519); its ECC blob does */
    key = 0;
    CHECKST(NCryptCreatePersistedKey(prov, &key, BCRYPT_ECDH_ALGORITHM, NULL, 0, 0), 0);
    CHECKST(NCryptSetProperty(key, NCRYPT_ECC_CURVE_NAME_PROPERTY, (BYTE *)L"curve25519", sizeof L"curve25519", 0), 0);
    DWORD v = NCRYPT_ALLOW_PLAINTEXT_EXPORT_FLAG, n = 0;
    CHECKST(NCryptSetProperty(key, NCRYPT_EXPORT_POLICY_PROPERTY, (BYTE *)&v, 4, 0), 0);
    CHECKST(NCryptFinalizeKey(key, 0), 0);
    BYTE b[512];
    memset(b, 0xcc, sizeof b);
    CHECKST(NCryptExportKey(key, 0, NCRYPT_PKCS8_PRIVATE_KEY_BLOB, NULL, b, sizeof b, &n, 0), NTE_NOT_SUPPORTED);
    CHECK(b[0] == 0xcc);
    CHECKST(NCryptExportKey(key, 0, NCRYPT_PKCS8_PRIVATE_KEY_BLOB, NULL, NULL, 0, &n, 0), NTE_NOT_SUPPORTED);
    CHECKST(NCryptExportKey(key, 0, BCRYPT_ECCPRIVATE_BLOB, NULL, b, sizeof b, &n, 0), 0);
    CHECK(n == sizeof(BCRYPT_ECCKEY_BLOB) + 3 * 32);
    NCryptFreeObject(key);
    NCryptFreeObject(prov);
}
static void test_pkcs8_iterations(void)
{
    /* the iteration count of an encrypted PKCS#8 import is limited to 600000, as .NET's (bug: none,
     * so a blob stating 2^31-1 iterations held NCryptImportKey for minutes, wrong password or not) */
    static WCHAR pw[] = L"pw";
    NCryptBuffer sb = { sizeof pw, NCRYPTBUFFER_PKCS_SECRET, pw };
    NCryptBufferDesc sd = { NCRYPTBUFFER_VERSION, 1, &sb };
    NCRYPT_PROV_HANDLE prov = open_prov();
    NCRYPT_KEY_HANDLE key = 0;
    DWORD t0 = GetTickCount();
    CHECKST(NCryptImportKey(prov, 0, NCRYPT_PKCS8_PRIVATE_KEY_BLOB, &sd, &key, (BYTE *)enc_pbes2_600001, sizeof enc_pbes2_600001, 0), NTE_BAD_DATA);
    CHECKST(NCryptImportKey(prov, 0, NCRYPT_PKCS8_PRIVATE_KEY_BLOB, &sd, &key, (BYTE *)enc_p12_600001, sizeof enc_p12_600001, 0), NTE_BAD_DATA);
    CHECK(GetTickCount() - t0 < 200);   /* refused before any key derivation */
    CHECK(!key);
    CHECKST(NCryptImportKey(prov, 0, NCRYPT_PKCS8_PRIVATE_KEY_BLOB, &sd, &key, (BYTE *)enc_scrypt, sizeof enc_scrypt, 0), NTE_NOT_SUPPORTED);
    /* the limit itself is fine */
    CHECKST(NCryptImportKey(prov, 0, NCRYPT_PKCS8_PRIVATE_KEY_BLOB, &sd, &key, (BYTE *)enc_pbes2_600000, sizeof enc_pbes2_600000, 0), 0);
    CHECK(get_wstr(key, NCRYPT_ALGORITHM_PROPERTY, L"ECDSA_P256"));
    NCryptFreeObject(key);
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

/* ---- review fixes (topic 84): key files, names, deletion, concurrent writers */
/* the path of a stored user key's file, through Z: (the prefix holds crypto/cng/user) */
static BOOL key_file(NCRYPT_KEY_HANDLE key, char *out, size_t n)
{
    char pfx[MAX_PATH]; WCHAR un[128]; DWORD l = 0;
    if (!GetEnvironmentVariableA("TITANIA_PREFIX", pfx, sizeof pfx)) return FALSE;
    if (NCryptGetProperty(key, NCRYPT_UNIQUE_NAME_PROPERTY, (BYTE *)un, sizeof un, &l, 0) || !l) return FALSE;
    for (const WCHAR *c = un; *c; c++) if (!((*c >= '0' && *c <= '9') || (*c >= 'a' && *c <= 'f') || *c == '.' || *c == 'k' || *c == 'e' || *c == 'y')) return FALSE;
    snprintf(out, n, "Z:%s/crypto/cng/user/%ls", pfx, un);
    for (char *c = out; *c; c++) if (*c == '/') *c = '\\';
    return TRUE;
}
static DWORD read_all(const char *path, BYTE *b, DWORD cb)
{
    HANDLE f = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    DWORD n = 0;
    if (f == INVALID_HANDLE_VALUE) return 0;
    if (!ReadFile(f, b, cb, &n, NULL)) n = 0;
    CloseHandle(f);
    return n;
}
static BOOL write_all(const char *path, const BYTE *b, DWORD cb)   /* an existing file only */
{
    HANDLE f = CreateFileA(path, GENERIC_WRITE, 0, NULL, TRUNCATE_EXISTING, 0, NULL);
    DWORD n = 0;
    if (f == INVALID_HANDLE_VALUE) return FALSE;
    BOOL ok = WriteFile(f, b, cb, &n, NULL) && n == cb;
    CloseHandle(f);
    return ok;
}
static void test_key_files(void)
{
    NCRYPT_PROV_HANDLE prov = open_prov();
    NCRYPT_KEY_HANDLE key = 0, k2 = 0;
    char path[MAX_PATH], path2[MAX_PATH];
    static BYTE orig[8192], mod[8192], other[8192];
    DWORD n, n2;
    CHECKST(NCryptCreatePersistedKey(prov, &key, BCRYPT_ECDSA_P256_ALGORITHM, L"Titania-Tamper", 0, NCRYPT_OVERWRITE_KEY_FLAG), 0);
    CHECKST(NCryptFinalizeKey(key, 0), 0);
    CHECKST(NCryptCreatePersistedKey(prov, &k2, BCRYPT_ECDSA_P256_ALGORITHM, L"Titania-Tamper2", 0, NCRYPT_OVERWRITE_KEY_FLAG), 0);
    CHECKST(NCryptFinalizeKey(k2, 0), 0);
    if (!key_file(key, path, sizeof path) || !key_file(k2, path2, sizeof path2) || !(n = read_all(path, orig, sizeof orig)) || !(n2 = read_all(path2, other, sizeof other))) {
        printf("FAIL line %d: key files not found (TITANIA_PREFIX)\n", __LINE__); fails++;
    } else {
        CHECK(n > 40 && !memcmp(orig, "TNK2", 4));
        /* the header is authenticated: Export Policy 0 edited to 3 does not open (bug: it did, and the
         * key then exported in plain text) */
        memcpy(mod, orig, n); mod[4] = 3;
        CHECK(write_all(path, mod, n));
        CHECKST(NCryptOpenKey(prov, &k2, L"Titania-Tamper", 0, 0), NTE_BAD_KEYSET);
        /* the algorithm label too (bug: a key labelled with another algorithm opened as it) */
        memcpy(mod, orig, n); memcpy(mod + 24 + 7, "384", 3);   /* "ECDSA_P256" -> "ECDSA_P384" */
        CHECK(write_all(path, mod, n));
        CHECKST(NCryptOpenKey(prov, &k2, L"Titania-Tamper", 0, 0), NTE_BAD_KEYSET);
        /* a truncated file */
        CHECK(write_all(path, orig, n - 1));
        CHECKST(NCryptOpenKey(prov, &k2, L"Titania-Tamper", 0, 0), NTE_BAD_KEYSET);
        /* another key's (valid) file under this name: it claims another name and does not open as this
         * one (bug: it opened, and the next persist overwrote the other key) */
        CHECK(write_all(path, other, n2));
        CHECKST(NCryptOpenKey(prov, &k2, L"Titania-Tamper", 0, 0), NTE_BAD_KEYSET);
        CHECK(write_all(path, orig, n));
        k2 = 0;
        CHECKST(NCryptOpenKey(prov, &k2, L"Titania-Tamper", 0, 0), 0);
        CHECK(get_wstr(k2, NCRYPT_ALGORITHM_PROPERTY, L"ECDSA_P256"));
        NCryptFreeObject(k2);
    }
    CHECKST(NCryptDeleteKey(key, 0), 0);
    CHECKST(NCryptOpenKey(prov, &key, L"Titania-Tamper2", 0, 0), 0);
    CHECKST(NCryptDeleteKey(key, 0), 0);
    NCryptFreeObject(prov);
}
static void test_key_names(void)
{
    /* names are case-insensitive for every letter, as Windows' upcase table (bug: ASCII only, so
     * "äkey-ж" did not find "ÄKEY-Ж") */
    NCRYPT_PROV_HANDLE prov = open_prov();
    NCRYPT_KEY_HANDLE key = 0, k2 = 0;
    CHECKST(NCryptCreatePersistedKey(prov, &key, BCRYPT_ECDSA_P256_ALGORITHM, L"\x00C4KEY-\x0416", 0, NCRYPT_OVERWRITE_KEY_FLAG), 0);
    CHECKST(NCryptFinalizeKey(key, 0), 0);
    CHECKST(NCryptOpenKey(prov, &k2, L"\x00E4key-\x0436", 0, 0), 0);
    CHECK(get_wstr(k2, NCRYPT_NAME_PROPERTY, L"\x00C4KEY-\x0416"));   /* the name as created */
    NCryptFreeObject(k2);
    CHECKST(NCryptCreatePersistedKey(prov, &k2, BCRYPT_ECDSA_P256_ALGORITHM, L"\x00E4KEY-\x0436", 0, 0), NTE_EXISTS);
    CHECKST(NCryptOpenKey(prov, &k2, L"\x00E4key-\x0437", 0, 0), NTE_BAD_KEYSET);   /* another letter */
    CHECK(enum_has(prov, 0, L"\x00C4KEY-\x0416", L"ECDSA_P256") == 1);
    CHECKST(NCryptDeleteKey(key, 0), 0);
    CHECKST(NCryptOpenKey(prov, &k2, L"\x00E4key-\x0436", 0, 0), NTE_BAD_KEYSET);
    NCryptFreeObject(prov);
}
static void test_overwrite_delete(void)
{
    /* NCryptDeleteKey of an unfinalized key made with NCRYPT_OVERWRITE_KEY_FLAG over a stored name
     * leaves the stored key alone (bug: its file was deleted) */
    NCRYPT_PROV_HANDLE prov = open_prov();
    NCRYPT_KEY_HANDLE key = 0, k2 = 0;
    CHECKST(NCryptCreatePersistedKey(prov, &key, BCRYPT_ECDSA_P256_ALGORITHM, L"Titania-Victim", 0, NCRYPT_OVERWRITE_KEY_FLAG), 0);
    CHECKST(NCryptFinalizeKey(key, 0), 0);
    NCryptFreeObject(key);
    CHECKST(NCryptCreatePersistedKey(prov, &key, BCRYPT_RSA_ALGORITHM, L"Titania-Victim", 0, NCRYPT_OVERWRITE_KEY_FLAG), 0);
    CHECKST(NCryptDeleteKey(key, 0), 0);
    CHECKST(NCryptFreeObject(key), NTE_INVALID_HANDLE);   /* the handle is gone */
    CHECKST(NCryptOpenKey(prov, &k2, L"Titania-Victim", 0, 0), 0);
    CHECK(get_wstr(k2, NCRYPT_ALGORITHM_PROPERTY, L"ECDSA_P256"));
    CHECKST(NCryptDeleteKey(k2, 0), 0);
    /* the same for an import with NCRYPT_DO_NOT_FINALIZE_FLAG */
    CHECKST(NCryptCreatePersistedKey(prov, &key, BCRYPT_ECDSA_P256_ALGORITHM, L"Titania-Victim", 0, 0), 0);
    CHECKST(NCryptFinalizeKey(key, 0), 0);
    NCryptFreeObject(key);
    NCryptBuffer nb = { sizeof L"Titania-Victim", NCRYPTBUFFER_PKCS_KEY_NAME, (void *)L"Titania-Victim" };
    NCryptBufferDesc nd = { NCRYPTBUFFER_VERSION, 1, &nb };
    CHECKST(NCryptImportKey(prov, 0, BCRYPT_RSAPUBLIC_BLOB, &nd, &key, rsa_pub, sizeof rsa_pub, NCRYPT_OVERWRITE_KEY_FLAG | NCRYPT_DO_NOT_FINALIZE_FLAG), 0);
    CHECKST(NCryptDeleteKey(key, 0), 0);
    CHECKST(NCryptOpenKey(prov, &k2, L"Titania-Victim", 0, 0), 0);
    CHECK(get_wstr(k2, NCRYPT_ALGORITHM_PROPERTY, L"ECDSA_P256"));
    CHECKST(NCryptDeleteKey(k2, 0), 0);
    NCryptFreeObject(prov);
}
/* two handles of one stored key rewrite its file (the certificate property) at once */
static NCRYPT_KEY_HANDLE writer_key[2];
static DWORD WINAPI cert_writer(void *arg)
{
    int i = (int)(INT_PTR)arg;
    static BYTE certs[2][3000];
    DWORD len = i ? 3000 : 700;
    memset(certs[i], i ? 'B' : 'A', len);
    for (int r = 0; r < 40; r++)
        if (NCryptSetProperty(writer_key[i], NCRYPT_CERTIFICATE_PROPERTY, certs[i], len, 0)) return 1;
    return 0;
}
static void test_concurrent_writers(void)
{
    /* the file is replaced atomically (bug: both writers shared "<file>.tmp" opened with O_TRUNC and
     * could rename a mix of the two into place) */
    NCRYPT_PROV_HANDLE prov = open_prov();
    NCRYPT_KEY_HANDLE key = 0;
    CHECKST(NCryptCreatePersistedKey(prov, &key, BCRYPT_ECDSA_P256_ALGORITHM, L"Titania-Writers", 0, NCRYPT_OVERWRITE_KEY_FLAG), 0);
    CHECKST(NCryptFinalizeKey(key, 0), 0);
    NCryptFreeObject(key);
    CHECKST(NCryptOpenKey(prov, &writer_key[0], L"Titania-Writers", 0, 0), 0);
    CHECKST(NCryptOpenKey(prov, &writer_key[1], L"Titania-Writers", 0, 0), 0);
    HANDLE t[2];
    for (int i = 0; i < 2; i++) t[i] = CreateThread(NULL, 0, cert_writer, (void *)(INT_PTR)i, 0, NULL);
    int opened = 0, bad = 0;
    while (WaitForMultipleObjects(2, t, TRUE, 0) == WAIT_TIMEOUT) {   /* the file is always a whole key */
        NCRYPT_KEY_HANDLE k = 0;
        if (NCryptOpenKey(prov, &k, L"Titania-Writers", 0, 0)) bad++;
        else { opened++; NCryptFreeObject(k); }
    }
    for (int i = 0; i < 2; i++) { DWORD rc = 1; GetExitCodeThread(t[i], &rc); CHECK(rc == 0); CloseHandle(t[i]); }
    CHECK(!bad);
    BYTE c[4096]; DWORD n = 0;
    CHECKST(NCryptOpenKey(prov, &key, L"Titania-Writers", 0, 0), 0);
    CHECKST(NCryptGetProperty(key, NCRYPT_CERTIFICATE_PROPERTY, c, sizeof c, &n, 0), 0);
    CHECK((n == 700 && c[0] == 'A' && c[699] == 'A') || (n == 3000 && c[0] == 'B' && c[2999] == 'B'));
    CHECKST(NCryptDeleteKey(key, 0), 0);
    NCryptFreeObject(writer_key[0]); NCryptFreeObject(writer_key[1]);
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
    CHECK_DWORD(key, NCRYPT_EXPORT_POLICY_PROPERTY, NCRYPT_ALLOW_EXPORT_FLAG | NCRYPT_ALLOW_PLAINTEXT_EXPORT_FLAG);   /* CRYPT_EXPORTABLE */
    BYTE pb[1024]; DWORD pn;
    CHECKST(NCryptExportKey(key, 0, BCRYPT_RSAFULLPRIVATE_BLOB, NULL, pb, sizeof pb, &pn, 0), 0);
    NCryptFreeObject(key);
    /* a CSP key without CRYPT_EXPORTABLE stays non-exportable, by key handle and by the container's
     * key spec (bug: every translated key had Export Policy 3 and left in plain text) */
    HCRYPTKEY ck2 = 0;
    HCRYPTPROV cp2 = 0;
    CHECK(CryptAcquireContextW(&cp2, NULL, MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_VERIFYCONTEXT));
    CHECK(CryptGenKey(cp2, AT_KEYEXCHANGE, 1024 << 16, &ck2));
    pn = sizeof pb;
    CHECK(!CryptExportKey(ck2, 0, PRIVATEKEYBLOB, 0, pb, &pn) && GetLastError() == (DWORD)NTE_BAD_KEY_STATE);
    CHECKST(NCryptTranslateHandle(NULL, &key, cp2, ck2, AT_KEYEXCHANGE, 0), 0);
    CHECK_DWORD(key, NCRYPT_EXPORT_POLICY_PROPERTY, 0);
    CHECKST(NCryptExportKey(key, 0, BCRYPT_RSAFULLPRIVATE_BLOB, NULL, pb, sizeof pb, &pn, 0), NTE_NOT_SUPPORTED);
    CHECKST(NCryptExportKey(key, 0, LEGACY_RSAPRIVATE_BLOB, NULL, pb, sizeof pb, &pn, 0), NTE_NOT_SUPPORTED);
    CHECKST(NCryptExportKey(key, 0, BCRYPT_RSAPUBLIC_BLOB, NULL, pb, sizeof pb, &pn, 0), 0);
    NCryptFreeObject(key);
    CHECKST(NCryptTranslateHandle(NULL, &key, cp2, 0, AT_KEYEXCHANGE, 0), 0);
    CHECK_DWORD(key, NCRYPT_EXPORT_POLICY_PROPERTY, 0);
    CHECKST(NCryptExportKey(key, 0, NCRYPT_PKCS8_PRIVATE_KEY_BLOB, NULL, pb, sizeof pb, &pn, 0), NTE_NOT_SUPPORTED);
    NCryptFreeObject(key);
    CryptDestroyKey(ck2); CryptReleaseContext(cp2, 0);
    /* a destroyed CSP key handle is no key (bug: it was read after free) */
    CHECK(CryptAcquireContextW(&cp2, NULL, MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_VERIFYCONTEXT));
    CHECK(CryptGenKey(cp2, AT_SIGNATURE, 1024 << 16, &ck2));
    CHECK(CryptDestroyKey(ck2));
    CHECKST(NCryptTranslateHandle(NULL, &key, 0, ck2, AT_SIGNATURE, 0), NTE_BAD_KEYSET);
    CryptReleaseContext(cp2, 0);
    CHECKST(NCryptTranslateHandle(NULL, &key, cp2, 0, AT_SIGNATURE, 0), NTE_INVALID_HANDLE);   /* a released provider */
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
    CHECKST(NCryptNotifyChangeKey(prov, &ev, 0), NTE_INVALID_PARAMETER);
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
    test_export_policy_types();
    test_pkcs8_algorithms();
    test_pkcs8_iterations();
    test_persisted();
    test_key_files();
    test_key_names();
    test_overwrite_delete();
    test_concurrent_writers();
    test_provider();
    printf(fails ? "NCRYPT FAILED (%d)\n" : "NCRYPT OK\n", fails);
    return fails != 0;
}
