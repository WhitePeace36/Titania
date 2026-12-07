/*
 * Regression tests for Topic 485: remaining unterminated tt_safe_strnlen / tt_safe_wcsnlen
 * guard-page over-read / unbounded-sink hardening across:
 *   1. src/crypt_asn1.cpp   (OID info, OID function sets/registry, CryptEncode/DecodeObjectEx)
 *   2. src/ntdll_rtl_ext.cpp (RtlQueryRegistryValues, Rtl*Registry*, RtlDosSearchPath_U)
 *   3. src/wininet.cpp      (InternetCombineUrlW/A)
 *   4. src/advpack.cpp      (OpenINFEngineW/A, AddDelBackupEntryW/A)
 *   5. src/actctx.cpp       (RtlQueryActivationContextApplicationSettings, QueryActCtxSettingsW,
 *                            FindActCtxSectionStringW/A)
 *   6. src/winspool_ext.cpp (AllocSplStr, ReallocSplStr, FormatPrinterForRegistryKey,
 *                            FormatRegistryKeyForPrinter, PackStrings, ConstructPrinterFriendlyName,
 *                            PrintUIEntryW, DeletePortW)
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <wincrypt.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { \
        g_pass++; \
    } else { \
        printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

/* Guarded allocation: [usable_bytes readable][4096 bytes PAGE_NOACCESS]. */
typedef struct {
    BYTE *base;
    BYTE *guard;
    size_t usable;
} GuardBuf;

static int guard_init(GuardBuf *g, size_t usable_pages)
{
    size_t usable = usable_pages * 4096u;
    size_t total = usable + 4096u;
    BYTE *p = (BYTE *)VirtualAlloc(NULL, total, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!p) return 0;
    DWORD old_prot = 0;
    if (!VirtualProtect(p + usable, 4096u, PAGE_NOACCESS, &old_prot)) {
        VirtualFree(p, 0, MEM_RELEASE);
        return 0;
    }
    g->base = p;
    g->guard = p + usable;
    g->usable = usable;
    return 1;
}

static void guard_free(GuardBuf *g)
{
    if (g->base) {
        VirtualFree(g->base, 0, MEM_RELEASE);
        g->base = NULL;
        g->guard = NULL;
        g->usable = 0;
    }
}

/* Returns a char* with exactly `n` non-NUL bytes immediately preceding the PAGE_NOACCESS page. */
static char *unterm_a(GuardBuf *g, size_t n, char fill)
{
    char *p = (char *)(g->guard - n);
    memset(p, (unsigned char)fill, n);
    return p;
}

/* Returns a WCHAR* with exactly `n` non-NUL WCHARs immediately preceding the PAGE_NOACCESS page. */
static WCHAR *unterm_w(GuardBuf *g, size_t n, WCHAR fill)
{
    WCHAR *p = (WCHAR *)(g->guard - n * sizeof(WCHAR));
    for (size_t i = 0; i < n; i++) p[i] = fill;
    return p;
}

/* 1. src/crypt_asn1.cpp */
typedef struct {
    DWORD cbSize;
    LPCSTR pszOID;
    LPCWSTR pwszName;
    DWORD dwGroupId;
    union {
        DWORD dwValue;
        DWORD Algid;
        DWORD dwLength;
    };
    CRYPT_DATA_BLOB ExtraInfo;
    LPCWSTR pwszCNGAlgid;
    LPCWSTR pwszCNGExtraAlgid;
} OID_INFO_485_;

static void test_crypt_asn1(GuardBuf *g)
{
    HMODULE mod = LoadLibraryA("crypt32.dll");
    CHECK(mod != NULL, "load crypt32.dll");
    if (!mod) return;

    typedef BOOL (WINAPI *pCryptRegisterOIDInfo_t)(const OID_INFO_485_ *, DWORD);
    typedef BOOL (WINAPI *pCryptUnregisterOIDInfo_t)(const OID_INFO_485_ *);
    typedef LPCWSTR (WINAPI *pCryptFindLocalizedName_t)(LPCWSTR);
    typedef HCRYPTOIDFUNCSET (WINAPI *pCryptInitOIDFunctionSet_t)(LPCSTR, DWORD);
    typedef BOOL (WINAPI *pCryptInstallOIDFunctionAddress_t)(HMODULE, DWORD, LPCSTR, DWORD, const CRYPT_OID_FUNC_ENTRY *, DWORD);
    typedef BOOL (WINAPI *pCryptGetOIDFunctionAddress_t)(HCRYPTOIDFUNCSET, DWORD, LPCSTR, DWORD, void **, HCRYPTOIDFUNCADDR *);
    typedef BOOL (WINAPI *pCryptGetDefaultOIDFunctionAddress_t)(HCRYPTOIDFUNCSET, DWORD, LPCWSTR, DWORD, void **, HCRYPTOIDFUNCADDR *);
    typedef BOOL (WINAPI *pCryptRegisterDefaultOIDFunction_t)(DWORD, LPCSTR, DWORD, LPCWSTR);
    typedef BOOL (WINAPI *pCryptUnregisterDefaultOIDFunction_t)(DWORD, LPCSTR, LPCWSTR);
    typedef BOOL (WINAPI *pCryptRegisterOIDFunction_t)(DWORD, LPCSTR, LPCSTR, LPCWSTR, LPCSTR);
    typedef BOOL (WINAPI *pCryptUnregisterOIDFunction_t)(DWORD, LPCSTR, LPCSTR);
    typedef BOOL (WINAPI *pCryptGetOIDFunctionValue_t)(DWORD, LPCSTR, LPCSTR, LPCWSTR, DWORD *, BYTE *, DWORD *);
    typedef BOOL (WINAPI *pCryptSetOIDFunctionValue_t)(DWORD, LPCSTR, LPCSTR, LPCWSTR, DWORD, const BYTE *, DWORD);
    typedef BOOL (WINAPI *pCryptEncodeObjectEx_t)(DWORD, LPCSTR, const void *, DWORD, PCRYPT_ENCODE_PARA, void *, DWORD *);
    typedef BOOL (WINAPI *pCryptDecodeObjectEx_t)(DWORD, LPCSTR, const BYTE *, DWORD, DWORD, PCRYPT_DECODE_PARA, void *, DWORD *);

    pCryptRegisterOIDInfo_t pRegOidInfo = (pCryptRegisterOIDInfo_t)(void *)GetProcAddress(mod, "CryptRegisterOIDInfo");
    pCryptUnregisterOIDInfo_t pUnregOidInfo = (pCryptUnregisterOIDInfo_t)(void *)GetProcAddress(mod, "CryptUnregisterOIDInfo");
    pCryptFindLocalizedName_t pFindLoc = (pCryptFindLocalizedName_t)(void *)GetProcAddress(mod, "CryptFindLocalizedName");
    pCryptInitOIDFunctionSet_t pInitSet = (pCryptInitOIDFunctionSet_t)(void *)GetProcAddress(mod, "CryptInitOIDFunctionSet");
    pCryptInstallOIDFunctionAddress_t pInstallFn = (pCryptInstallOIDFunctionAddress_t)(void *)GetProcAddress(mod, "CryptInstallOIDFunctionAddress");
    pCryptGetOIDFunctionAddress_t pGetFn = (pCryptGetOIDFunctionAddress_t)(void *)GetProcAddress(mod, "CryptGetOIDFunctionAddress");
    pCryptGetDefaultOIDFunctionAddress_t pGetDefFn = (pCryptGetDefaultOIDFunctionAddress_t)(void *)GetProcAddress(mod, "CryptGetDefaultOIDFunctionAddress");
    pCryptRegisterDefaultOIDFunction_t pRegDefFn = (pCryptRegisterDefaultOIDFunction_t)(void *)GetProcAddress(mod, "CryptRegisterDefaultOIDFunction");
    pCryptUnregisterDefaultOIDFunction_t pUnregDefFn = (pCryptUnregisterDefaultOIDFunction_t)(void *)GetProcAddress(mod, "CryptUnregisterDefaultOIDFunction");
    pCryptRegisterOIDFunction_t pRegFn = (pCryptRegisterOIDFunction_t)(void *)GetProcAddress(mod, "CryptRegisterOIDFunction");
    pCryptUnregisterOIDFunction_t pUnregFn = (pCryptUnregisterOIDFunction_t)(void *)GetProcAddress(mod, "CryptUnregisterOIDFunction");
    pCryptGetOIDFunctionValue_t pGetVal = (pCryptGetOIDFunctionValue_t)(void *)GetProcAddress(mod, "CryptGetOIDFunctionValue");
    pCryptSetOIDFunctionValue_t pSetVal = (pCryptSetOIDFunctionValue_t)(void *)GetProcAddress(mod, "CryptSetOIDFunctionValue");
    pCryptEncodeObjectEx_t pEncEx = (pCryptEncodeObjectEx_t)(void *)GetProcAddress(mod, "CryptEncodeObjectEx");
    pCryptDecodeObjectEx_t pDecEx = (pCryptDecodeObjectEx_t)(void *)GetProcAddress(mod, "CryptDecodeObjectEx");

    CHECK(pRegOidInfo && pUnregOidInfo && pFindLoc && pInitSet && pInstallFn && pGetFn &&
          pGetDefFn && pRegDefFn && pUnregDefFn && pRegFn && pUnregFn && pGetVal && pSetVal &&
          pEncEx && pDecEx, "resolve crypt_asn1 exports");
    if (!pRegOidInfo || !pUnregOidInfo || !pFindLoc || !pInitSet || !pInstallFn || !pGetFn ||
        !pGetDefFn || !pRegDefFn || !pUnregDefFn || !pRegFn || !pUnregFn || !pGetVal || !pSetVal ||
        !pEncEx || !pDecEx) return;

    /* Tier 2: CryptRegisterOIDInfo exact-bound len+1 over-reads (pwszName=512, pwszCNGAlgid=256, pwszCNGExtraAlgid=256) */
    OID_INFO_485_ oi;
    memset(&oi, 0, sizeof(oi));
    oi.cbSize = sizeof(oi);
    oi.pszOID = unterm_a(g, 512, '1');
    oi.dwGroupId = 1;
    CHECK(!pRegOidInfo(&oi, 0), "CryptRegisterOIDInfo unterm pszOID(512)");

    memset(&oi, 0, sizeof(oi));
    oi.cbSize = sizeof(oi);
    oi.pszOID = "1.2.3.4.485.1";
    oi.pwszName = unterm_w(g, 512, L'N');
    oi.dwGroupId = 1;
    CHECK(!pRegOidInfo(&oi, 0), "CryptRegisterOIDInfo unterm pwszName(512)");

    memset(&oi, 0, sizeof(oi));
    oi.cbSize = sizeof(oi);
    oi.pszOID = "1.2.3.4.485.2";
    oi.pwszName = L"ok485";
    oi.pwszCNGAlgid = unterm_w(g, 256, L'C');
    oi.dwGroupId = 1;
    CHECK(!pRegOidInfo(&oi, 0), "CryptRegisterOIDInfo unterm pwszCNGAlgid(256)");

    memset(&oi, 0, sizeof(oi));
    oi.cbSize = sizeof(oi);
    oi.pszOID = "1.2.3.4.485.3";
    oi.pwszName = L"ok485";
    oi.pwszCNGExtraAlgid = unterm_w(g, 256, L'E');
    oi.dwGroupId = 1;
    CHECK(!pRegOidInfo(&oi, 0), "CryptRegisterOIDInfo unterm pwszCNGExtraAlgid(256)");

    memset(&oi, 0, sizeof(oi));
    oi.cbSize = sizeof(oi);
    oi.pszOID = unterm_a(g, 512, '1');
    oi.dwGroupId = 1;
    CHECK(!pUnregOidInfo(&oi), "CryptUnregisterOIDInfo unterm pszOID(512)");

    CHECK(pFindLoc(unterm_w(g, 256, L'R')) == NULL, "CryptFindLocalizedName unterm(256)");

    /* Tier 3: OID function sets */
    CHECK(pInitSet(unterm_a(g, 512, 'S'), 0) == NULL, "CryptInitOIDFunctionSet unterm(512)");
    HCRYPTOIDFUNCSET valid_set = pInitSet("Crypt485GuardSet", 0);
    CHECK(valid_set != NULL, "CryptInitOIDFunctionSet valid");

    CRYPT_OID_FUNC_ENTRY ent = { "1.2.3.485", (void *)(uintptr_t)0x1234 };
    CHECK(!pInstallFn(NULL, X509_ASN_ENCODING, unterm_a(g, 512, 'I'), 1, &ent, 0),
          "CryptInstallOIDFunctionAddress unterm name(512)");
    CRYPT_OID_FUNC_ENTRY bad_ent = { unterm_a(g, 512, 'O'), (void *)(uintptr_t)0x1234 };
    CHECK(!pInstallFn(NULL, X509_ASN_ENCODING, "Crypt485GuardSet", 1, &bad_ent, 0),
          "CryptInstallOIDFunctionAddress unterm oid(512)");

    void *fn_out = NULL;
    HCRYPTOIDFUNCADDR hfunc = NULL;
    if (valid_set) {
        CHECK(!pGetFn(valid_set, X509_ASN_ENCODING, unterm_a(g, 512, 'G'), 0, &fn_out, &hfunc),
              "CryptGetOIDFunctionAddress unterm oid(512)");
        CHECK(!pGetDefFn(valid_set, X509_ASN_ENCODING, unterm_w(g, 1024, L'D'), 0, &fn_out, &hfunc),
              "CryptGetDefaultOIDFunctionAddress unterm dll(1024)");
    }

    CHECK(!pRegDefFn(X509_ASN_ENCODING, unterm_a(g, 512, 'F'), 0, L"nonexistent485.dll"),
          "CryptRegisterDefaultOIDFunction unterm func(512)");
    CHECK(!pRegDefFn(X509_ASN_ENCODING, "Crypt485DefFunc", 0, unterm_w(g, 1024, L'D')),
          "CryptRegisterDefaultOIDFunction unterm dll(1024)");
    CHECK(!pUnregDefFn(X509_ASN_ENCODING, unterm_a(g, 512, 'F'), L"nonexistent485.dll"),
          "CryptUnregisterDefaultOIDFunction unterm func(512)");
    CHECK(!pUnregDefFn(X509_ASN_ENCODING, "Crypt485DefFunc", unterm_w(g, 1024, L'D')),
          "CryptUnregisterDefaultOIDFunction unterm dll(1024)");

    /* Tier 2 #13 + Tier 3: CryptRegisterOIDFunction / Unregister / GetValue / SetValue */
    CHECK(!pRegFn(X509_ASN_ENCODING, unterm_a(g, 512, 'N'), "1.2.3.485", L"foo.dll", "fn"),
          "CryptRegisterOIDFunction unterm name(512)");
    CHECK(!pRegFn(X509_ASN_ENCODING, "Crypt485Fn", unterm_a(g, 512, 'O'), L"foo.dll", "fn"),
          "CryptRegisterOIDFunction unterm oid(512)");
    CHECK(!pRegFn(X509_ASN_ENCODING, "Crypt485Fn", "1.2.3.485", unterm_w(g, 1024, L'L'), "fn"),
          "CryptRegisterOIDFunction unterm dll(1024)");
    CHECK(!pRegFn(X509_ASN_ENCODING, "Crypt485Fn", "1.2.3.485", L"foo.dll", unterm_a(g, 512, 'X')),
          "CryptRegisterOIDFunction unterm fn(512)");

    CHECK(!pUnregFn(X509_ASN_ENCODING, unterm_a(g, 512, 'N'), "1.2.3.485"),
          "CryptUnregisterOIDFunction unterm name(512)");
    CHECK(!pUnregFn(X509_ASN_ENCODING, "Crypt485Fn", unterm_a(g, 512, 'O')),
          "CryptUnregisterOIDFunction unterm oid(512)");

    DWORD vtype = 0, vcb = 0;
    CHECK(!pGetVal(X509_ASN_ENCODING, unterm_a(g, 512, 'F'), "1.2.3.485", L"Val", &vtype, NULL, &vcb),
          "CryptGetOIDFunctionValue unterm func(512)");
    CHECK(!pGetVal(X509_ASN_ENCODING, "Crypt485Fn", unterm_a(g, 512, 'O'), L"Val", &vtype, NULL, &vcb),
          "CryptGetOIDFunctionValue unterm oid(512)");
    CHECK(!pGetVal(X509_ASN_ENCODING, "Crypt485Fn", "1.2.3.485", unterm_w(g, 512, L'V'), &vtype, NULL, &vcb),
          "CryptGetOIDFunctionValue unterm val_name(512)");

    DWORD dw = 42;
    CHECK(!pSetVal(X509_ASN_ENCODING, unterm_a(g, 512, 'F'), "1.2.3.485", L"Val", REG_DWORD, (const BYTE *)&dw, sizeof(dw)),
          "CryptSetOIDFunctionValue unterm func(512)");
    CHECK(!pSetVal(X509_ASN_ENCODING, "Crypt485Fn", unterm_a(g, 512, 'O'), L"Val", REG_DWORD, (const BYTE *)&dw, sizeof(dw)),
          "CryptSetOIDFunctionValue unterm oid(512)");
    CHECK(!pSetVal(X509_ASN_ENCODING, "Crypt485Fn", "1.2.3.485", unterm_w(g, 512, L'V'), REG_DWORD, (const BYTE *)&dw, sizeof(dw)),
          "CryptSetOIDFunctionValue unterm val_name(512)");

    /* CryptEncodeObjectEx / CryptDecodeObjectEx with unterminated lpszStructType + positive control */
    int intval = 7;
    BYTE der[16];
    DWORD dlen = sizeof(der);
    CHECK(!pEncEx(X509_ASN_ENCODING, unterm_a(g, 512, '2'), &intval, 0, NULL, der, &dlen),
          "CryptEncodeObjectEx unterm type(512)");
    CHECK(!pEncEx(X509_ASN_ENCODING, unterm_a(g, 8, '2'), &intval, 0, NULL, der, &dlen),
          "CryptEncodeObjectEx short unterm type(8)");
    dlen = sizeof(der);
    CHECK(pEncEx(X509_ASN_ENCODING, X509_INTEGER, &intval, 0, NULL, der, &dlen) && dlen == 3,
          "CryptEncodeObjectEx positive control");

    int back = 0;
    DWORD blen = sizeof(back);
    CHECK(!pDecEx(X509_ASN_ENCODING, unterm_a(g, 512, '2'), der, dlen, 0, NULL, &back, &blen),
          "CryptDecodeObjectEx unterm type(512)");
    blen = sizeof(back);
    CHECK(pDecEx(X509_ASN_ENCODING, X509_INTEGER, der, dlen, 0, NULL, &back, &blen) && back == 7,
          "CryptDecodeObjectEx positive control");
}

/* 2. src/ntdll_rtl_ext.cpp */
typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    WCHAR *Buffer;
} USTR_;

typedef NTSTATUS (WINAPI *PRTL_QUERY_REG_ROUTINE_)(const WCHAR *, ULONG, void *, ULONG, void *, void *);
typedef struct {
    PRTL_QUERY_REG_ROUTINE_ QueryRoutine;
    ULONG Flags;
    const WCHAR *Name;
    void *EntryContext;
    ULONG DefaultType;
    void *DefaultData;
    ULONG DefaultLength;
} QREG_TABLE_;

static void test_ntdll_rtl_ext(GuardBuf *g)
{
    HMODULE mod = GetModuleHandleA("ntdll.dll");
    CHECK(mod != NULL, "ntdll.dll handle");
    if (!mod) return;

    typedef NTSTATUS (WINAPI *pRtlCheckRegistryKey_t)(ULONG, WCHAR *);
    typedef NTSTATUS (WINAPI *pRtlCreateRegistryKey_t)(ULONG, WCHAR *);
    typedef NTSTATUS (WINAPI *pRtlDeleteRegistryValue_t)(ULONG, const WCHAR *, const WCHAR *);
    typedef NTSTATUS (WINAPI *pRtlWriteRegistryValue_t)(ULONG, const WCHAR *, const WCHAR *, ULONG, void *, ULONG);
    typedef NTSTATUS (WINAPI *pRtlQueryRegistryValues_t)(ULONG, const WCHAR *, QREG_TABLE_ *, void *, void *);
    typedef ULONG (WINAPI *pRtlDosSearchPath_U_t)(const WCHAR *, const WCHAR *, const WCHAR *, ULONG, WCHAR *, WCHAR **);

    pRtlCheckRegistryKey_t pCheckReg = (pRtlCheckRegistryKey_t)(void *)GetProcAddress(mod, "RtlCheckRegistryKey");
    pRtlCreateRegistryKey_t pCreateReg = (pRtlCreateRegistryKey_t)(void *)GetProcAddress(mod, "RtlCreateRegistryKey");
    pRtlDeleteRegistryValue_t pDelVal = (pRtlDeleteRegistryValue_t)(void *)GetProcAddress(mod, "RtlDeleteRegistryValue");
    pRtlWriteRegistryValue_t pWriteVal = (pRtlWriteRegistryValue_t)(void *)GetProcAddress(mod, "RtlWriteRegistryValue");
    pRtlQueryRegistryValues_t pQryReg = (pRtlQueryRegistryValues_t)(void *)GetProcAddress(mod, "RtlQueryRegistryValues");
    pRtlDosSearchPath_U_t pSearchPath = (pRtlDosSearchPath_U_t)(void *)GetProcAddress(mod, "RtlDosSearchPath_U");

    CHECK(pCheckReg && pCreateReg && pDelVal && pWriteVal && pQryReg && pSearchPath,
          "resolve ntdll_rtl_ext exports");
    if (!pCheckReg || !pCreateReg || !pDelVal || !pWriteVal || !pQryReg || !pSearchPath) return;

    /* RtlCheck/Create/Delete/WriteRegistry* with exact 32768-WCHAR unterminated strings */
    CHECK(pCheckReg(5 /* RTL_REGISTRY_USER */, unterm_w(g, 32768, L'K')) != 0,
          "RtlCheckRegistryKey unterm(32768)");
    CHECK(pCreateReg(5, unterm_w(g, 32768, L'K')) != 0,
          "RtlCreateRegistryKey unterm(32768)");
    CHECK(pDelVal(5, L"Software\\Nonexistent485", unterm_w(g, 32768, L'V')) != 0,
          "RtlDeleteRegistryValue unterm value_name(32768)");
    DWORD dummy = 1;
    CHECK(pWriteVal(5, L"Software\\Nonexistent485", unterm_w(g, 32768, L'V'), REG_DWORD, &dummy, sizeof(dummy)) != 0,
          "RtlWriteRegistryValue unterm name(32768)");

    /* Tier 2 #18: RtlQueryRegistryValues DefaultData REG_SZ (32768 WCHARs -> (n+1)*2 over-read) */
    USTR_ dst = { 0, 0, NULL };
    QREG_TABLE_ tbl[2];
    memset(tbl, 0, sizeof(tbl));
    tbl[0].Flags = 0x20 /* RTL_QUERY_REGISTRY_DIRECT */;
    tbl[0].Name = L"NoSuchValue485";
    tbl[0].EntryContext = &dst;
    tbl[0].DefaultType = REG_SZ;
    tbl[0].DefaultData = unterm_w(g, 32768, L'Z');
    tbl[0].DefaultLength = 0;
    NTSTATUS st = pQryReg(5 /* RTL_REGISTRY_USER */, L"Software", tbl, NULL, NULL);
    CHECK(st != 0, "RtlQueryRegistryValues unterm DefaultData REG_SZ(32768) st=0x%lx", (unsigned long)st);

    /* Tier 4: DefaultData REG_MULTI_SZ unterminated */
    memset(tbl, 0, sizeof(tbl));
    tbl[0].Flags = 0x20 /* DIRECT */ | 0x10 /* NOEXPAND */;
    tbl[0].Name = L"NoSuchValue485";
    tbl[0].EntryContext = &dst;
    tbl[0].DefaultType = REG_MULTI_SZ;
    tbl[0].DefaultData = unterm_w(g, 32768, L'M');
    tbl[0].DefaultLength = 0;
    st = pQryReg(5, L"Software", tbl, NULL, NULL);
    CHECK(st != 0, "RtlQueryRegistryValues unterm DefaultData REG_MULTI_SZ(32768) st=0x%lx", (unsigned long)st);

    /* Tier 4: q.Name unterminated 32768 WCHARs (value name & subkey) */
    memset(tbl, 0, sizeof(tbl));
    tbl[0].Flags = 0x20;
    tbl[0].Name = unterm_w(g, 32768, L'Q');
    tbl[0].EntryContext = &dst;
    st = pQryReg(5, L"Software", tbl, NULL, NULL);
    CHECK(st != 0, "RtlQueryRegistryValues unterm q.Name(32768) st=0x%lx", (unsigned long)st);

    memset(tbl, 0, sizeof(tbl));
    tbl[0].Flags = 0x01 /* RTL_QUERY_REGISTRY_SUBKEY */;
    tbl[0].Name = unterm_w(g, 32768, L'S');
    st = pQryReg(5, L"Software", tbl, NULL, NULL);
    CHECK(st != 0, "RtlQueryRegistryValues unterm subkey(32768) st=0x%lx", (unsigned long)st);

    /* Tier 3: RtlDosSearchPath_U search(32768), paths(65536), ext(1024) */
    WCHAR outbuf[260];
    CHECK(pSearchPath(L"C:\\Windows", unterm_w(g, 32768, L'a'), NULL, sizeof(outbuf), outbuf, NULL) == 0,
          "RtlDosSearchPath_U unterm search(32768)");
    CHECK(pSearchPath(unterm_w(g, 65536, L'C'), L"nonexistent485.dll", NULL, sizeof(outbuf), outbuf, NULL) == 0,
          "RtlDosSearchPath_U unterm paths(65536)");
    CHECK(pSearchPath(L"C:\\Windows", L"nonexistent485", unterm_w(g, 1024, L'x'), sizeof(outbuf), outbuf, NULL) == 0,
          "RtlDosSearchPath_U unterm ext(1024)");
}

/* 3. src/wininet.cpp */
static void test_wininet(GuardBuf *g)
{
    HMODULE mod = LoadLibraryA("wininet.dll");
    CHECK(mod != NULL, "load wininet.dll");
    if (!mod) return;

    typedef BOOL (WINAPI *pInternetCombineUrlW_t)(LPCWSTR, LPCWSTR, LPWSTR, LPDWORD, DWORD);
    typedef BOOL (WINAPI *pInternetCombineUrlA_t)(LPCSTR, LPCSTR, LPSTR, LPDWORD, DWORD);

    pInternetCombineUrlW_t pCombW = (pInternetCombineUrlW_t)(void *)GetProcAddress(mod, "InternetCombineUrlW");
    pInternetCombineUrlA_t pCombA = (pInternetCombineUrlA_t)(void *)GetProcAddress(mod, "InternetCombineUrlA");
    CHECK(pCombW && pCombA, "resolve InternetCombineUrlW/A");
    if (!pCombW || !pCombA) return;

    WCHAR wout[256];
    DWORD wlen = 256;
    CHECK(!pCombW(unterm_w(g, 32768, L'a'), L"rel.html", wout, &wlen, 0),
          "InternetCombineUrlW unterm base(32768)");
    wlen = 256;
    CHECK(!pCombW(L"https://example.com/dir/", unterm_w(g, 32768, L'b'), wout, &wlen, 0),
          "InternetCombineUrlW unterm rel(32768)");
    wlen = 256;
    CHECK(pCombW(L"https://example.com/dir/", L"page.html", wout, &wlen, 0) &&
          wcscmp(wout, L"https://example.com/dir/page.html") == 0,
          "InternetCombineUrlW positive control");

    char aout[256];
    DWORD alen = 256;
    CHECK(!pCombA(unterm_a(g, 32768, 'a'), "rel.html", aout, &alen, 0),
          "InternetCombineUrlA unterm base(32768)");
    alen = 256;
    CHECK(!pCombA("https://example.com/dir/", unterm_a(g, 32768, 'b'), aout, &alen, 0),
          "InternetCombineUrlA unterm rel(32768)");
    alen = 256;
    CHECK(pCombA("https://example.com/dir/", "page.html", aout, &alen, 0) &&
          strcmp(aout, "https://example.com/dir/page.html") == 0,
          "InternetCombineUrlA positive control");
}

/* 4. src/advpack.cpp */
static void test_advpack(GuardBuf *g)
{
    HMODULE mod = LoadLibraryA("advpack.dll");
    CHECK(mod != NULL, "load advpack.dll");
    if (!mod) return;

    typedef HRESULT (WINAPI *pOpenINFEngineW_t)(LPCWSTR, LPCWSTR, DWORD, void **, void *);
    typedef HRESULT (WINAPI *pOpenINFEngineA_t)(LPCSTR, LPCSTR, DWORD, void **, void *);
    typedef HRESULT (WINAPI *pAddDelBackupEntryW_t)(LPCWSTR, LPCWSTR, LPCWSTR, DWORD);
    typedef HRESULT (WINAPI *pAddDelBackupEntryA_t)(LPCSTR, LPCSTR, LPCSTR, DWORD);

    pOpenINFEngineW_t pOpenW = (pOpenINFEngineW_t)(void *)GetProcAddress(mod, "OpenINFEngineW");
    pOpenINFEngineA_t pOpenA = (pOpenINFEngineA_t)(void *)GetProcAddress(mod, "OpenINFEngineA");
    pAddDelBackupEntryW_t pBackupW = (pAddDelBackupEntryW_t)(void *)GetProcAddress(mod, "AddDelBackupEntryW");
    pAddDelBackupEntryA_t pBackupA = (pAddDelBackupEntryA_t)(void *)GetProcAddress(mod, "AddDelBackupEntryA");
    CHECK(pOpenW && pOpenA && pBackupW && pBackupA, "resolve advpack exports");
    if (!pOpenW || !pOpenA || !pBackupW || !pBackupA) return;

    void *hinf = NULL;
    CHECK(pOpenW(unterm_w(g, 65536, L'I'), NULL, 0, &hinf, NULL) == E_INVALIDARG,
          "OpenINFEngineW unterm inf_file(65536)");
    CHECK(pOpenA(unterm_a(g, 65536, 'I'), NULL, 0, &hinf, NULL) == E_INVALIDARG,
          "OpenINFEngineA unterm inf_file(65536)");
    CHECK(pBackupW(unterm_w(g, 1u << 20, L'F'), L"C:\\tmp", L"base", 0) == E_INVALIDARG,
          "AddDelBackupEntryW unterm file_list(1M)");
    CHECK(pBackupA(unterm_a(g, 1u << 20, 'F'), "C:\\tmp", "base", 0) == E_INVALIDARG,
          "AddDelBackupEntryA unterm file_list(1M)");
}

/* 5. src/actctx.cpp */
static void test_actctx(GuardBuf *g)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    CHECK(ntdll && k32, "ntdll & kernel32 handles");
    if (!ntdll || !k32) return;

    typedef NTSTATUS (WINAPI *pRtlQueryActCtxSettings_t)(DWORD, void *, const WCHAR *, const WCHAR *, WCHAR *, SIZE_T, SIZE_T *);
    typedef BOOL (WINAPI *pQueryActCtxSettingsW_t)(DWORD, HANDLE, LPCWSTR, LPCWSTR, LPWSTR, SIZE_T, SIZE_T *);
    typedef BOOL (WINAPI *pFindActCtxSectionStringW_t)(DWORD, const GUID *, ULONG, LPCWSTR, PACTCTX_SECTION_KEYED_DATA);
    typedef BOOL (WINAPI *pFindActCtxSectionStringA_t)(DWORD, const GUID *, ULONG, LPCSTR, PACTCTX_SECTION_KEYED_DATA);

    pRtlQueryActCtxSettings_t pRtlQry = (pRtlQueryActCtxSettings_t)(void *)GetProcAddress(ntdll, "RtlQueryActivationContextApplicationSettings");
    pQueryActCtxSettingsW_t pQryW = (pQueryActCtxSettingsW_t)(void *)GetProcAddress(k32, "QueryActCtxSettingsW");
    pFindActCtxSectionStringW_t pFindW = (pFindActCtxSectionStringW_t)(void *)GetProcAddress(k32, "FindActCtxSectionStringW");
    pFindActCtxSectionStringA_t pFindA = (pFindActCtxSectionStringA_t)(void *)GetProcAddress(k32, "FindActCtxSectionStringA");
    CHECK(pRtlQry && pQryW && pFindW && pFindA, "resolve actctx exports");
    if (!pRtlQry || !pQryW || !pFindW || !pFindA) return;

    WCHAR buf[64];
    SIZE_T retlen = 0;
    CHECK(pRtlQry(0, NULL, unterm_w(g, 32768, L'N'), L"dpiAware", buf, 64, &retlen) == (NTSTATUS)0xC0000005,
          "RtlQueryActivationContextApplicationSettings unterm ns(32768)");
    CHECK(pRtlQry(0, NULL, NULL, unterm_w(g, 32768, L'K'), buf, 64, &retlen) == (NTSTATUS)0xC0000005,
          "RtlQueryActivationContextApplicationSettings unterm name(32768)");

    SetLastError(0);
    CHECK(!pQryW(0, NULL, unterm_w(g, 32768, L'N'), L"dpiAware", buf, 64, &retlen) &&
          GetLastError() == ERROR_NOACCESS,
          "QueryActCtxSettingsW unterm ns(32768) err=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(!pQryW(0, NULL, NULL, unterm_w(g, 32768, L'K'), buf, 64, &retlen) &&
          GetLastError() == ERROR_NOACCESS,
          "QueryActCtxSettingsW unterm name(32768) err=%lu", (unsigned long)GetLastError());

    ACTCTX_SECTION_KEYED_DATA kd;
    memset(&kd, 0, sizeof(kd));
    kd.cbSize = sizeof(kd);
    SetLastError(0);
    CHECK(!pFindW(0, NULL, 2, unterm_w(g, 32768, L'S'), &kd) && GetLastError() == ERROR_NOACCESS,
          "FindActCtxSectionStringW unterm(32768) err=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(!pFindA(0, NULL, 2, unterm_a(g, 32768, 'S'), &kd) && GetLastError() == ERROR_NOACCESS,
          "FindActCtxSectionStringA unterm(32768) err=%lu", (unsigned long)GetLastError());
}

/* 6. src/winspool_ext.cpp */
static void test_winspool_ext(GuardBuf *g)
{
    HMODULE spl = LoadLibraryA("spoolss.dll");
    HMODULE pui = LoadLibraryA("printui.dll");
    CHECK(spl && pui, "load spoolss.dll & printui.dll");
    if (!spl || !pui) return;

    typedef LPWSTR (WINAPI *pAllocSplStr_t)(LPCWSTR);
    typedef BOOL (WINAPI *pDllFreeSplStr_t)(LPWSTR);
    typedef BOOL (WINAPI *pReallocSplStr_t)(LPWSTR *, LPCWSTR);
    typedef DWORD (WINAPI *pFmtPrn_t)(LPCWSTR, LPWSTR, DWORD);
    typedef LPBYTE (WINAPI *pPackStrings_t)(LPCWSTR *, LPBYTE, const DWORD *, LPBYTE);
    typedef BOOL (WINAPI *pDeletePortW_t)(LPWSTR, HWND, LPWSTR);
    typedef BOOL (WINAPI *pConstructFriendly_t)(LPCWSTR, LPWSTR, LPDWORD);
    typedef void (WINAPI *pPrintUIEntryW_t)(HWND, HINSTANCE, LPCWSTR, DWORD);

    pAllocSplStr_t pAllocStr = (pAllocSplStr_t)(void *)GetProcAddress(spl, "AllocSplStr");
    pDllFreeSplStr_t pFreeStr = (pDllFreeSplStr_t)(void *)GetProcAddress(spl, "DllFreeSplStr");
    pReallocSplStr_t pReallocStr = (pReallocSplStr_t)(void *)GetProcAddress(spl, "ReallocSplStr");
    pFmtPrn_t pFmtPrn2Reg = (pFmtPrn_t)(void *)GetProcAddress(spl, "FormatPrinterForRegistryKey");
    pFmtPrn_t pFmtReg2Prn = (pFmtPrn_t)(void *)GetProcAddress(spl, "FormatRegistryKeyForPrinter");
    pPackStrings_t pPack = (pPackStrings_t)(void *)GetProcAddress(spl, "PackStrings");
    pDeletePortW_t pDelPort = (pDeletePortW_t)(void *)GetProcAddress(spl, "DeletePortW");
    pConstructFriendly_t pFriendly = (pConstructFriendly_t)(void *)GetProcAddress(pui, "ConstructPrinterFriendlyName");
    pPrintUIEntryW_t pPrintUI = (pPrintUIEntryW_t)(void *)GetProcAddress(pui, "PrintUIEntryW");

    CHECK(pAllocStr && pFreeStr && pReallocStr && pFmtPrn2Reg && pFmtReg2Prn &&
          pPack && pDelPort && pFriendly && pPrintUI,
          "resolve winspool_ext exports");
    if (!pAllocStr || !pFreeStr || !pReallocStr || !pFmtPrn2Reg || !pFmtReg2Prn ||
        !pPack || !pDelPort || !pFriendly || !pPrintUI) return;

    CHECK(pAllocStr(unterm_w(g, 65536, L'P')) == NULL, "AllocSplStr unterm(65536)");
    LPWSTR good = pAllocStr(L"Printer485");
    CHECK(good != NULL && wcscmp(good, L"Printer485") == 0, "AllocSplStr positive control");
    CHECK(!pReallocStr(&good, unterm_w(g, 65536, L'Q')), "ReallocSplStr unterm(65536)");
    if (good) pFreeStr(good);

    WCHAR fbuf[64];
    CHECK(pFmtPrn2Reg(unterm_w(g, 32768, L'\\'), fbuf, 64) == ERROR_INVALID_PARAMETER,
          "FormatPrinterForRegistryKey unterm(32768)");
    CHECK(pFmtReg2Prn(unterm_w(g, 32768, L','), fbuf, 64) == ERROR_INVALID_PARAMETER,
          "FormatRegistryKeyForPrinter unterm(32768)");
    CHECK(pFmtPrn2Reg(L"\\\\srv\\prn", fbuf, 64) == ERROR_SUCCESS && wcscmp(fbuf, L",,srv,prn") == 0,
          "FormatPrinterForRegistryKey positive control");

    /* PackStrings stops cleanly on unterminated 32768-WCHAR string without touching guard page */
    LPCWSTR srcs[1] = { unterm_w(g, 32768, L'K') };
    DWORD offs[2] = { 0, 0xFFFFFFFFu };
    BYTE pbuf[256];
    memset(pbuf, 0, sizeof(pbuf));
    LPBYTE ret_end = pPack(srcs, pbuf, offs, pbuf + sizeof(pbuf));
    CHECK(ret_end == pbuf + sizeof(pbuf), "PackStrings unterm(32768) did not pack");

    /* read_str_arg via DeletePortW */
    CHECK(!pDelPort(NULL, NULL, unterm_w(g, 32768, L'D')), "DeletePortW unterm port(32768)");

    /* printui: ConstructPrinterFriendlyName & PrintUIEntryW */
    DWORD cch = 64;
    CHECK(!pFriendly(unterm_w(g, 32768, L'F'), fbuf, &cch),
          "ConstructPrinterFriendlyName unterm(32768)");
    pPrintUI(NULL, NULL, unterm_w(g, 32768, L'X'), 0);
    CHECK(1, "PrintUIEntryW unterm(32768) survived without SIGSEGV");
}

int main(void)
{
    GuardBuf g = { NULL, NULL, 0 };
    /* 513 usable pages (2 MiB + 4 KiB) + 1 PAGE_NOACCESS guard page covers up to 1M WCHARs (2 MiB). */
    if (!guard_init(&g, 513)) {
        printf("FAIL: VirtualAlloc guard buffer failed err=%lu\n", (unsigned long)GetLastError());
        return 1;
    }

    test_crypt_asn1(&g);
    test_ntdll_rtl_ext(&g);
    test_wininet(&g);
    test_advpack(&g);
    test_actctx(&g);
    test_winspool_ext(&g);

    guard_free(&g);

    if (g_fail == 0) {
        printf("HARDENING_SAFE_CSTRNLEN_PART2_485 OK (%d/%d)\n", g_pass, g_pass);
        return 0;
    }
    printf("HARDENING_SAFE_CSTRNLEN_PART2_485 FAIL (%d passed, %d failed)\n", g_pass, g_fail);
    return 1;
}
