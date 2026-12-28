/*
 * Pass-2 Wave R19 Win11 10.0.26100 parity regression test (#92-#94, p8r7/dir_mail):
 *   #92 activeds / adsldpc: ADsEncodeBinaryData RFC 2254 + uppercase hex,
 *       ADsDecodeBinaryData Win11 lenient hex decoding with strict bounds (no OOB past NUL),
 *       ADsOpenObject / ADsGetObject returning E_FAIL on NULL/no-colon/bogus-provider paths.
 *   #93 resutils: ResUtilVerifyPrivatePropertyList (122 on truncation, 87 on bad name syntax,
 *       13 on malformed NUL/missing value), ResUtilVerifyPropertyTable (160 on NULL table,
 *       13 on out-of-range DWORD), ResUtilFindLongProperty rejecting DWORD with 13 while
 *       accepting LONG, streaming ResUtilFind*Property with strict bounds (no OOB AVs).
 *   #94 loadperf: LoadPerfCounterTextStringsW/A returning 87 (ERROR_INVALID_PARAMETER) on
 *       nonexistent INI paths while preserving real INI load/unload and UnloadPerf (2).
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

static uint64_t fnv1a_bytes(const void *p, size_t n)
{
    const uint8_t *b = (const uint8_t *)p;
    uint64_t h = 0xCBF29CE484222325ULL;
    for (size_t i = 0; i < n; i++) {
        h ^= (uint64_t)b[i];
        h *= 0x100000001B3ULL;
    }
    return h;
}

static void test_activeds(void)
{
    HMODULE h = LoadLibraryA("activeds.dll");
    CHECK(h != NULL, "LoadLibraryA(activeds.dll)");
    if (!h) return;

    typedef HRESULT (WINAPI *enc_t)(const BYTE *, DWORD, WCHAR **);
    typedef HRESULT (WINAPI *dec_t)(const WCHAR *, BYTE **, ULONG *);
    typedef BOOL    (WINAPI *free_t)(void *);
    typedef HRESULT (WINAPI *open_t)(const WCHAR *, const WCHAR *, const WCHAR *, DWORD, const GUID *, void **);
    typedef HRESULT (WINAPI *get_t)(const WCHAR *, const GUID *, void **);

    enc_t  pEnc  = (enc_t)(void *)GetProcAddress(h, "ADsEncodeBinaryData");
    dec_t  pDec  = (dec_t)(void *)GetProcAddress(h, "ADsDecodeBinaryData");
    free_t pFree = (free_t)(void *)GetProcAddress(h, "FreeADsMem");
    open_t pOpen = (open_t)(void *)GetProcAddress(h, "ADsOpenObject");
    get_t  pGet  = (get_t)(void *)GetProcAddress(h, "ADsGetObject");
    CHECK(pEnc && pDec && pFree && pOpen && pGet, "activeds exports present");
    if (!pEnc || !pDec || !pFree || !pOpen || !pGet) { FreeLibrary(h); return; }

    /* #92a: ADsEncodeBinaryData exact RFC 2254 + uppercase hex matching Win11 FNV-1a */
    const BYTE sample[6] = { 0x00, 0x01, 0x41, 0x7F, 0x80, 0xFF };
    WCHAR *enc = NULL;
    HRESULT hr = pEnc(sample, sizeof(sample), &enc);
    CHECK(hr == S_OK && enc != NULL, "ADsEncodeBinaryData(sample) hr=0x%08lx", (unsigned long)hr);
    if (enc) {
        CHECK(wcscmp(enc, L"\\00\\01A\\7F\\80\\FF") == 0,
              "ADsEncodeBinaryData RFC2254 uppercase mismatch");
        uint64_t he = fnv1a_bytes(enc, wcslen(enc) * sizeof(WCHAR));
        CHECK(he == 0xc6175dc56bbf95d8ULL,
              "ADsEncodeBinaryData FNV-1a=0x%016llx (want c6175dc56bbf95d8)", (unsigned long long)he);
        pFree(enc);
        enc = NULL;
    }

    /* Special RFC 2254 chars: '(', ')', '*', '\\' escaped uppercase; printable ASCII literal */
    const BYTE specials[8] = { '(', ')', '*', '\\', ' ', 'z', '0', '~' };
    hr = pEnc(specials, sizeof(specials), &enc);
    CHECK(hr == S_OK && enc && wcscmp(enc, L"\\28\\29\\2A\\5C z0~") == 0,
          "ADsEncodeBinaryData specials hr=0x%08lx", (unsigned long)hr);
    if (enc) { pFree(enc); enc = NULL; }

    /* Full 0x00..0xFF round-trip */
    BYTE all256[256];
    for (int i = 0; i < 256; i++) all256[i] = (BYTE)i;
    hr = pEnc(all256, 256, &enc);
    CHECK(hr == S_OK && enc != NULL, "ADsEncodeBinaryData(256) hr=0x%08lx", (unsigned long)hr);
    if (enc) {
        BYTE *dec = NULL;
        ULONG dlen = 0;
        HRESULT dhr = pDec(enc, &dec, &dlen);
        CHECK(dhr == S_OK && dec != NULL && dlen == 256 && memcmp(dec, all256, 256) == 0,
              "ADsDecodeBinaryData(256) round-trip dhr=0x%08lx dlen=%lu", (unsigned long)dhr, (unsigned long)dlen);
        if (dec) pFree(dec);
        pFree(enc);
        enc = NULL;
    }

    /* #92b: ADsDecodeBinaryData accepts non-hex escapes (nibbles -> 0), matching Win11 */
    BYTE *dec = NULL;
    ULONG dlen = 0;
    hr = pDec(L"\\00\\01\\7f\\80\\ff\\ab\\?n+", &dec, &dlen);
    CHECK(hr == S_OK && dec != NULL && dlen == 8 &&
          fnv1a_bytes(dec, dlen) == 0xa8a2a132b10cde4aULL,
          "ADsDecodeBinaryData malformed escape hr=0x%08lx dlen=%lu h=0x%016llx",
          (unsigned long)hr, (unsigned long)dlen,
          (unsigned long long)(dec ? fnv1a_bytes(dec, dlen) : 0));
    if (dec) { pFree(dec); dec = NULL; }

    hr = pDec(L"\\ZZ", &dec, &dlen);
    CHECK(hr == S_OK && dec != NULL && dlen == 1 && dec[0] == 0x00,
          "ADsDecodeBinaryData(\\ZZ) -> S_OK {0x00}");
    if (dec) { pFree(dec); dec = NULL; }

    /* Strict bounds check against trailing short escape right before PAGE_NOACCESS */
    BYTE *guard = (BYTE *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (guard) {
        DWORD oldp = 0;
        VirtualProtect(guard + 4096, 4096, PAGE_NOACCESS, &oldp);
        WCHAR *edge1 = (WCHAR *)(guard + 4096 - 6 * sizeof(WCHAR));
        wcscpy(edge1, L"\\01\\a"); /* 5 chars + NUL = 6 WCHARs, ends exactly at page boundary */
        hr = pDec(edge1, &dec, &dlen);
        CHECK(hr == S_OK && dec != NULL && dlen == 2 && dec[0] == 0x01 && dec[1] == 0xA0,
              "ADsDecodeBinaryData edge \\a safe hr=0x%08lx dlen=%lu", (unsigned long)hr, (unsigned long)dlen);
        if (dec) { pFree(dec); dec = NULL; }

        WCHAR *edge2 = (WCHAR *)(guard + 4096 - 5 * sizeof(WCHAR));
        wcscpy(edge2, L"\\01\\"); /* trailing lone backslash */
        hr = pDec(edge2, &dec, &dlen);
        CHECK(hr == S_OK && dec != NULL && dlen == 2 && dec[0] == 0x01 && dec[1] == 0x00,
              "ADsDecodeBinaryData edge \\ safe hr=0x%08lx dlen=%lu", (unsigned long)hr, (unsigned long)dlen);
        if (dec) { pFree(dec); dec = NULL; }

        CHECK(pDec((const WCHAR *)(guard + 4096), &dec, &dlen) == (HRESULT)0x80005008u,
              "ADsDecodeBinaryData(unmapped) -> E_ADS_BAD_PARAMETER");
        VirtualFree(guard, 0, MEM_RELEASE);
    }

    /* adsldpc.dll forwarder parity */
    HMODULE hl = LoadLibraryA("adsldpc.dll");
    if (hl) {
        enc_t lEnc = (enc_t)(void *)GetProcAddress(hl, "ADsEncodeBinaryData");
        dec_t lDec = (dec_t)(void *)GetProcAddress(hl, "ADsDecodeBinaryData");
        free_t lFree = (free_t)(void *)GetProcAddress(hl, "FreeADsMem");
        if (lEnc && lDec && lFree) {
            WCHAR *lenc = NULL;
            CHECK(lEnc(sample, sizeof(sample), &lenc) == S_OK && lenc &&
                  wcscmp(lenc, L"\\00\\01A\\7F\\80\\FF") == 0, "adsldpc ADsEncodeBinaryData parity");
            if (lenc) lFree(lenc);
            BYTE *ldec = NULL; ULONG ldl = 0;
            CHECK(lDec(L"\\ZZ", &ldec, &ldl) == S_OK && ldec && ldl == 1 && ldec[0] == 0x00,
                  "adsldpc ADsDecodeBinaryData parity");
            if (ldec) lFree(ldec);
        }
        FreeLibrary(hl);
    }

    /* #92c: ADsOpenObject / ADsGetObject E_FAIL on NULL/no-colon/bogus-provider */
    void *obj = (void *)(uintptr_t)0xdead;
    CHECK(pOpen(NULL, NULL, NULL, 0, &IID_IUnknown, &obj) == E_FAIL && obj == NULL,
          "ADsOpenObject(NULL path) -> E_FAIL");
    obj = (void *)(uintptr_t)0xdead;
    CHECK(pOpen(L"NoColonPath", NULL, NULL, 0, &IID_IUnknown, &obj) == E_FAIL && obj == NULL,
          "ADsOpenObject(no colon) -> E_FAIL");
    obj = (void *)(uintptr_t)0xdead;
    CHECK(pOpen(L":emptyprov", NULL, NULL, 0, &IID_IUnknown, &obj) == E_FAIL && obj == NULL,
          "ADsOpenObject(:emptyprov) -> E_FAIL");
    obj = (void *)(uintptr_t)0xdead;
    CHECK(pGet(L"BogusProv://missing", &IID_IUnknown, &obj) == E_FAIL && obj == NULL,
          "ADsGetObject(BogusProv) -> E_FAIL");
    obj = (void *)(uintptr_t)0xdead;
    CHECK(pGet(NULL, &IID_IUnknown, &obj) == E_FAIL && obj == NULL,
          "ADsGetObject(NULL path) -> E_FAIL");
    CHECK(pOpen(L"LDAP://x", NULL, NULL, 0, NULL, &obj) == E_INVALIDARG,
          "ADsOpenObject(NULL iid) -> E_INVALIDARG");
    CHECK(pOpen(L"LDAP://x", NULL, NULL, 0, &IID_IUnknown, NULL) == E_INVALIDARG,
          "ADsOpenObject(NULL obj) -> E_INVALIDARG");

    FreeLibrary(h);
}

typedef struct {
    WCHAR *Name;
    WCHAR *KeyName;
    DWORD  Format;
    ULONG_PTR DefaultPtr;
    DWORD  Minimum;
    DWORD  Maximum;
    DWORD  Flags;
    DWORD  Offset;
} R19_PROP_ITEM;

typedef struct {
    DWORD  dwPort;
    WCHAR *pszHost;
} R19_PARAMS;

static size_t build_plist(BYTE *out)
{
    BYTE *p = out;
    DWORD cnt = 4, hdr[2], endm = 0;
    memcpy(p, &cnt, 4); p += 4;

    /* 1. Port (DWORD = 8443) */
    static const WCHAR n1[] = L"Port";
    hdr[0] = 0x00040003u; hdr[1] = sizeof(n1);
    memcpy(p, hdr, 8); p += 8;
    memset(p, 0, 12); memcpy(p, n1, sizeof(n1)); p += 12;
    hdr[0] = 0x00010002u; hdr[1] = 4;
    memcpy(p, hdr, 8); p += 8;
    DWORD v1 = 8443; memcpy(p, &v1, 4); p += 4;
    memcpy(p, &endm, 4); p += 4;

    /* 2. SignedVal (LONG = -42) */
    static const WCHAR n2[] = L"SignedVal";
    hdr[0] = 0x00040003u; hdr[1] = sizeof(n2);
    memcpy(p, hdr, 8); p += 8;
    memset(p, 0, 20); memcpy(p, n2, sizeof(n2)); p += 20;
    hdr[0] = 0x00010007u; hdr[1] = 4;
    memcpy(p, hdr, 8); p += 8;
    LONG v2 = -42; memcpy(p, &v2, 4); p += 4;
    memcpy(p, &endm, 4); p += 4;

    /* 3. Host (SZ = "n1") */
    static const WCHAR n3[] = L"Host", v3[] = L"n1";
    hdr[0] = 0x00040003u; hdr[1] = sizeof(n3);
    memcpy(p, hdr, 8); p += 8;
    memset(p, 0, 12); memcpy(p, n3, sizeof(n3)); p += 12;
    hdr[0] = 0x00010003u; hdr[1] = sizeof(v3);
    memcpy(p, hdr, 8); p += 8;
    memset(p, 0, 8); memcpy(p, v3, sizeof(v3)); p += 8;
    memcpy(p, &endm, 4); p += 4;

    /* 4. Bin (BINARY = {AA,BB,CC,DD}) */
    static const WCHAR n4[] = L"Bin";
    static const BYTE v4[4] = { 0xAA, 0xBB, 0xCC, 0xDD };
    hdr[0] = 0x00040003u; hdr[1] = sizeof(n4);
    memcpy(p, hdr, 8); p += 8;
    memcpy(p, n4, sizeof(n4)); p += 8;
    hdr[0] = 0x00010001u; hdr[1] = 4;
    memcpy(p, hdr, 8); p += 8;
    memcpy(p, v4, 4); p += 4;
    memcpy(p, &endm, 4); p += 4;

    return (size_t)(p - out);
}

static void test_resutils(void)
{
    HMODULE h = LoadLibraryA("resutils.dll");
    CHECK(h != NULL, "LoadLibraryA(resutils.dll)");
    if (!h) return;

    typedef DWORD (WINAPI *ver_priv_t)(const void *, DWORD);
    typedef DWORD (WINAPI *ver_tbl_t)(const R19_PROP_ITEM *, void *, BOOL, const void *, DWORD, BYTE *);
    typedef DWORD (WINAPI *find_dw_t)(const void *, DWORD, const WCHAR *, DWORD *);
    typedef DWORD (WINAPI *find_lg_t)(const void *, DWORD, const WCHAR *, LONG *);
    typedef DWORD (WINAPI *find_sz_t)(const void *, DWORD, const WCHAR *, WCHAR **);
    typedef DWORD (WINAPI *find_bin_t)(const void *, DWORD, const WCHAR *, BYTE **, DWORD *);

    ver_priv_t pVerPriv = (ver_priv_t)(void *)GetProcAddress(h, "ResUtilVerifyPrivatePropertyList");
    ver_tbl_t  pVerTbl  = (ver_tbl_t)(void *)GetProcAddress(h, "ResUtilVerifyPropertyTable");
    find_dw_t  pFindDw  = (find_dw_t)(void *)GetProcAddress(h, "ResUtilFindDwordProperty");
    find_lg_t  pFindLg  = (find_lg_t)(void *)GetProcAddress(h, "ResUtilFindLongProperty");
    find_sz_t  pFindSz  = (find_sz_t)(void *)GetProcAddress(h, "ResUtilFindSzProperty");
    find_bin_t pFindBin = (find_bin_t)(void *)GetProcAddress(h, "ResUtilFindBinaryProperty");
    CHECK(pVerPriv && pVerTbl && pFindDw && pFindLg && pFindSz && pFindBin, "resutils exports present");
    if (!pVerPriv || !pVerTbl || !pFindDw || !pFindLg || !pFindSz || !pFindBin) { FreeLibrary(h); return; }

    BYTE plist[256];
    memset(plist, 0, sizeof(plist));
    size_t plen = build_plist(plist);

    static const R19_PROP_ITEM tbl[3] = {
        { (WCHAR *)L"Port", NULL, 2 /* DWORD */, 80, 1, 65535, 0, (DWORD)offsetof(R19_PARAMS, dwPort) },
        { (WCHAR *)L"Host", NULL, 3 /* SZ */,     0, 0,     0, 0, (DWORD)offsetof(R19_PARAMS, pszHost) },
        { NULL, NULL, 0, 0, 0, 0, 0, 0 }
    };

    /* #93a: ResUtilVerifyPrivatePropertyList truncation -> 122 (ERROR_INSUFFICIENT_BUFFER) */
    CHECK(pVerPriv(plist, (DWORD)plen) == ERROR_SUCCESS, "VerPriv valid");
    CHECK(pVerPriv(plist, (DWORD)(plen + 16)) == ERROR_SUCCESS, "VerPriv trailing bytes valid");
    CHECK(pVerPriv(plist, 2) == ERROR_INSUFFICIENT_BUFFER, "VerPriv(2) -> 122");
    CHECK(pVerPriv(plist, 0) == ERROR_INSUFFICIENT_BUFFER, "VerPriv(0) -> 122");
    CHECK(pVerPriv(plist, 37) == ERROR_INSUFFICIENT_BUFFER, "VerPriv(trunc endmark) -> 122");
    CHECK(pVerPriv(NULL, (DWORD)plen) == ERROR_INVALID_PARAMETER, "VerPriv(NULL) -> 87");

    /* #93b: ResUtilVerifyPropertyTable(NULL table) -> 160 (ERROR_BAD_ARGUMENTS) */
    CHECK(pVerTbl(NULL, NULL, FALSE, plist, (DWORD)plen, NULL) == ERROR_BAD_ARGUMENTS,
          "VerTbl(NULL table) -> 160");

    /* #93c: ResUtilFindLongProperty strictly requires FORMAT_LONG (rejects DWORD with 13) */
    DWORD dv = 0;
    LONG lv = 0;
    CHECK(pFindDw(plist, (DWORD)plen, L"Port", &dv) == ERROR_SUCCESS && dv == 8443, "FindDw(Port) == 8443");
    CHECK(pFindLg(plist, (DWORD)plen, L"Port", &lv) == ERROR_INVALID_DATA, "FindLg(DWORD Port) -> 13");
    CHECK(pFindLg(plist, (DWORD)plen, L"SignedVal", &lv) == ERROR_SUCCESS && lv == -42, "FindLg(LONG SignedVal) == -42");

    /* #93d: Streaming scan finds earlier props even when trailing props are truncated/corrupt */
    DWORD trunc_len = 37; /* Prop 1 complete, ENDMARK truncated */
    dv = 0;
    CHECK(pFindDw(plist, trunc_len, L"Port", &dv) == ERROR_SUCCESS && dv == 8443,
          "FindDw finds Port before truncation");
    WCHAR *szp = NULL;
    CHECK(pFindSz(plist, trunc_len, L"Host", &szp) == ERROR_FILE_NOT_FOUND && szp == NULL,
          "FindSz returns 2 on truncated tail");

    /* Bad name syntax -> VerPriv/VerTbl return 87, Find skips non-name and finds later prop */
    BYTE bad_syn[256];
    memcpy(bad_syn, plist, plen);
    /* Offset 40 is Prop 2 ("SignedVal") Name Syntax (0x00040003) */
    bad_syn[42] = 0xFF; bad_syn[43] = 0xFF;
    CHECK(pVerPriv(bad_syn, (DWORD)plen) == ERROR_INVALID_PARAMETER, "VerPriv(bad name syntax) -> 87");
    CHECK(pVerTbl(tbl, NULL, TRUE, bad_syn, (DWORD)plen, NULL) == ERROR_INVALID_PARAMETER, "VerTbl(bad name syntax) -> 87");
    CHECK(pFindSz(bad_syn, (DWORD)plen, L"Host", &szp) == ERROR_SUCCESS && szp && wcscmp(szp, L"n1") == 0,
          "FindSz skips bad-syntax entry and finds Host");
    if (szp) { LocalFree(szp); szp = NULL; }

    /* Out-of-range DWORD in VerTbl -> 13 (ERROR_INVALID_DATA) without mutating pOutParams */
    BYTE bad_rng[256];
    memcpy(bad_rng, plist, plen);
    DWORD big_port = 139515u; /* > Maximum=65535 */
    memcpy(bad_rng + 32, &big_port, 4);
    R19_PARAMS pout = { 1234, (WCHAR *)(uintptr_t)0x5678 };
    CHECK(pVerPriv(bad_rng, (DWORD)plen) == ERROR_SUCCESS, "VerPriv(out-of-range port) still 0");
    CHECK(pVerTbl(tbl, NULL, TRUE, bad_rng, (DWORD)plen, (BYTE *)&pout) == ERROR_INVALID_DATA &&
          pout.dwPort == 1234 && pout.pszHost == (WCHAR *)(uintptr_t)0x5678,
          "VerTbl(out-of-range port) -> 13 and preserves pOutParams");

    /* Unterminated name -> VerPriv returns 13 */
    BYTE bad_nul[256];
    memcpy(bad_nul, plist, plen);
    bad_nul[21] = 0xFF; /* break NUL terminator of "Port\0" */
    CHECK(pVerPriv(bad_nul, (DWORD)plen) == ERROR_INVALID_DATA, "VerPriv(unterminated name) -> 13");

    /* Guard-page OOB safety check on truncated property list */
    BYTE *guard = (BYTE *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (guard) {
        DWORD oldp = 0;
        VirtualProtect(guard + 4096, 4096, PAGE_NOACCESS, &oldp);
        BYTE *edge = guard + 4096 - 17;
        memcpy(edge, plist, 17);
        CHECK(pVerPriv(edge, 17) == ERROR_INSUFFICIENT_BUFFER, "VerPriv edge guard -> 122");
        CHECK(pFindDw(edge, 17, L"Port", &dv) == ERROR_FILE_NOT_FOUND, "FindDw edge guard -> 2 (no OOB)");
        BYTE *bp = NULL; DWORD bsz = 0;
        CHECK(pFindBin(edge, 17, L"Bin", &bp, &bsz) == ERROR_FILE_NOT_FOUND, "FindBin edge guard -> 2");
        VirtualFree(guard, 0, MEM_RELEASE);
    }

    FreeLibrary(h);
}

static void test_loadperf(void)
{
    HMODULE h = LoadLibraryA("loadperf.dll");
    CHECK(h != NULL, "LoadLibraryA(loadperf.dll)");
    if (!h) return;

    typedef DWORD (WINAPI *lpw_t)(const WCHAR *, BOOL);
    typedef DWORD (WINAPI *lpa_t)(const char *, BOOL);
    lpw_t pLoadW   = (lpw_t)(void *)GetProcAddress(h, "LoadPerfCounterTextStringsW");
    lpa_t pLoadA   = (lpa_t)(void *)GetProcAddress(h, "LoadPerfCounterTextStringsA");
    lpw_t pUnloadW = (lpw_t)(void *)GetProcAddress(h, "UnloadPerfCounterTextStringsW");
    CHECK(pLoadW && pLoadA && pUnloadW, "loadperf exports present");
    if (!pLoadW || !pLoadA || !pUnloadW) { FreeLibrary(h); return; }

    /* #94: nonexistent INI returns 87 (ERROR_INVALID_PARAMETER), Unload missing svc returns 2 */
    CHECK(pLoadW(L"lodctr Z:\\nonexistent_r19_1440.ini", TRUE) == ERROR_INVALID_PARAMETER,
          "LoadPerfW(missing ini) -> 87");
    CHECK(pLoadA("lodctr Z:\\nonexistent_r19_1440.ini", TRUE) == ERROR_INVALID_PARAMETER,
          "LoadPerfA(missing ini) -> 87");
    CHECK(pLoadW(NULL, TRUE) == ERROR_INVALID_PARAMETER, "LoadPerfW(NULL) -> 87");
    CHECK(pLoadA("", TRUE) == ERROR_INVALID_PARAMETER, "LoadPerfA(\"\") -> 87");
    CHECK(pUnloadW(L"unlodctr NonExistentSvc_r19_1440", TRUE) == ERROR_FILE_NOT_FOUND,
          "UnloadPerfW(missing svc) -> 2");

    /* Real INI round-trip still works end-to-end */
    WCHAR tmpdir[MAX_PATH], inipath[MAX_PATH], cmd[MAX_PATH + 32];
    DWORD n = GetTempPathW(MAX_PATH, tmpdir);
    CHECK(n > 0 && n < MAX_PATH, "GetTempPathW");
    if (n > 0 && n < MAX_PATH) {
        _snwprintf(inipath, MAX_PATH, L"%lsr19_perf_%lu.ini", tmpdir, (unsigned long)GetCurrentProcessId());
        HANDLE fh = CreateFileW(inipath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(fh != INVALID_HANDLE_VALUE, "create temp ini");
        if (fh != INVALID_HANDLE_VALUE) {
            static const char content[] =
                "[info]\r\n"
                "drivername=TitaniaR19PerfSvc\r\n"
                "[languages]\r\n"
                "009=English\r\n"
                "[text]\r\n"
                "R19_OBJ_009_NAME=R19 Object\r\n"
                "R19_OBJ_009_HELP=R19 Help\r\n";
            DWORD wr = 0;
            WriteFile(fh, content, (DWORD)(sizeof(content) - 1), &wr, NULL);
            CloseHandle(fh);

            _snwprintf(cmd, sizeof(cmd) / sizeof(cmd[0]), L"lodctr \"%ls\"", inipath);
            CHECK(pLoadW(cmd, TRUE) == ERROR_SUCCESS, "LoadPerfW(valid ini) -> 0");
            CHECK(pLoadW(cmd, TRUE) == ERROR_ALREADY_EXISTS, "LoadPerfW(dup) -> 183");
            CHECK(pUnloadW(L"unlodctr TitaniaR19PerfSvc", TRUE) == ERROR_SUCCESS, "UnloadPerfW(valid) -> 0");
            CHECK(pUnloadW(L"unlodctr TitaniaR19PerfSvc", TRUE) == ERROR_FILE_NOT_FOUND, "UnloadPerfW(again) -> 2");
            DeleteFileW(inipath);
        }
    }

    FreeLibrary(h);
}

int main(void)
{
    test_activeds();
    test_resutils();
    test_loadperf();
    if (g_fails) {
        fprintf(stderr, "TEST_FUZZ_R19_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_FUZZ_R19_1440 OK\n");
    return 0;
}
