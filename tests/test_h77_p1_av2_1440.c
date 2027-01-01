/*
 * Focused dual-arch regression test for Bug Hunt 77 Domain-2 Part B:
 *   - H77-AV-05: crypto (CryptSetKeyParam + sf_des2), dssenh (CPSetKeyParam /
 *     CPSetHashParam), dhcpcsvc (McastRequest/Renew/Release), shobj
 *     (CreateBoundaryDescriptorA/W + CreatePrivateNamespaceW), comctl32
 *     (EnumMRUListA/W + DrawShadowText), prntvpt (GetSchemaVersionThunk >1024W),
 *     shlwapi_ext (FixSlashesAndColonW >32768W + guard page + RO),
 *     schannel (SspiPrepareForCredWrite >32767W target + full_user).
 *   - H77-AV-06: etw (EnumerateTraceGuids), snmp_net_ext (mprapi transport/
 *     interface/device/ipinip CRUD+Enum), gdi_font_emf_ext (UnloadNetworkFonts),
 *     gdiplus_text (GdipGetFontCollectionFamilyList), pdh (PdhWriteRelogSample).
 *   - H77-PRF-07: etw (EventActivityIdControl new_unique_guid) and crypto
 *     (SystemFunction001/006/007 sf_des_block & sf_md4 lock-free warm singletons).
 */
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <wincrypt.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0;
static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        g_fails++; \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
    } \
} while (0)

static BYTE *g_ro_page = NULL;
static BYTE *g_noaccess_page = NULL;

/* 1. crypto.cpp: CryptSetKeyParam fault-safe peek + SystemFunction001/006/007 */
static void test_crypto_h77(void)
{
    HCRYPTPROV hProv = 0;
    CHECK(CryptAcquireContextA(&hProv, NULL, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT),
          "CryptAcquireContextA RSA_AES err=%lu", (unsigned long)GetLastError());
    if (hProv) {
        HCRYPTKEY hKey = 0;
        CHECK(CryptGenKey(hProv, CALG_AES_128, CRYPT_EXPORTABLE, &hKey),
              "CryptGenKey AES_128 err=%lu", (unsigned long)GetLastError());
        if (hKey) {
            BYTE iv[16] = {1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16};
            CHECK(CryptSetKeyParam(hKey, KP_IV, iv, 0), "CryptSetKeyParam KP_IV valid");
            CHECK(!CryptSetKeyParam(hKey, KP_IV, g_noaccess_page, 0) && GetLastError() == ERROR_INVALID_PARAMETER,
                  "CryptSetKeyParam KP_IV NOACCESS err=%lu", (unsigned long)GetLastError());

            DWORD mode = CRYPT_MODE_CBC;
            CHECK(CryptSetKeyParam(hKey, KP_MODE, (const BYTE *)&mode, 0), "CryptSetKeyParam KP_MODE valid");
            CHECK(!CryptSetKeyParam(hKey, KP_MODE, g_noaccess_page, 0), "CryptSetKeyParam KP_MODE NOACCESS");

            CRYPT_DATA_BLOB salt_bad = { 8, g_noaccess_page };
            CHECK(!CryptSetKeyParam(hKey, KP_SALT_EX, (const BYTE *)&salt_bad, 0) && GetLastError() == ERROR_INVALID_PARAMETER,
                  "CryptSetKeyParam KP_SALT_EX bad pbData err=%lu", (unsigned long)GetLastError());
            BYTE salt_bytes[8] = {0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88};
            CRYPT_DATA_BLOB salt_ok = { 8, salt_bytes };
            CHECK(CryptSetKeyParam(hKey, KP_SALT_EX, (const BYTE *)&salt_ok, 0), "CryptSetKeyParam KP_SALT_EX valid");
            CryptDestroyKey(hKey);
        }
        CryptReleaseContext(hProv, 0);
    }

    /* H77-PRF-07 + sf_des2: SystemFunction001 (DES-ECB) & SystemFunction006/007 (LM/NT MD4) */
    HMODULE hCryptBase = LoadLibraryA("cryptbase.dll");
    HMODULE hAdv = LoadLibraryA("advapi32.dll");
    typedef LONG (WINAPI *SF001_t)(const BYTE *, const BYTE *, BYTE *);
    typedef LONG (WINAPI *SF006_t)(const char *, BYTE *);
    typedef struct { USHORT Length; USHORT MaximumLength; WCHAR *Buffer; } US_T;
    typedef LONG (WINAPI *SF007_t)(const US_T *, BYTE *);

    SF001_t pSF001 = hCryptBase ? (SF001_t)GetProcAddress(hCryptBase, "SystemFunction001") : NULL;
    SF006_t pSF006 = hAdv ? (SF006_t)GetProcAddress(hAdv, "SystemFunction006") : NULL;
    SF007_t pSF007 = hAdv ? (SF007_t)GetProcAddress(hAdv, "SystemFunction007") : NULL;
    if (pSF001) {
        const BYTE pt[8] = {0x01,0x23,0x45,0x67,0x89,0xab,0xcd,0xef};
        const BYTE key[7] = {0x10,0x20,0x30,0x40,0x50,0x60,0x70};
        BYTE ct1[8] = {0}, ct2[8] = {0};
        CHECK(pSF001(pt, key, ct1) == 0 && pSF001(pt, key, ct2) == 0 && memcmp(ct1, ct2, 8) == 0,
              "SystemFunction001 warm DES-ECB repeat consistent");
    }
    if (pSF006) {
        BYTE h1[16] = {0}, h2[16] = {0};
        CHECK(pSF006("password", h1) == 0 && pSF006("password", h2) == 0 && memcmp(h1, h2, 16) == 0,
              "SystemFunction006 LM hash consistent");
    }
    if (pSF007) {
        WCHAR pw[] = L"test1234";
        US_T us = { (USHORT)(8 * sizeof(WCHAR)), (USHORT)(9 * sizeof(WCHAR)), pw };
        BYTE h1[16] = {0}, h2[16] = {0};
        CHECK(pSF007(&us, h1) == 0 && pSF007(&us, h2) == 0 && memcmp(h1, h2, 16) == 0,
              "SystemFunction007 warm MD4 repeat consistent");
    }
}

/* 2. dssenh.cpp: CPSetKeyParam(KP_IV/KP_MODE) & CPSetHashParam(HP_HASHVAL) */
static void test_dssenh_h77(void)
{
    HMODULE hDss = LoadLibraryA("dssenh.dll");
    CHECK(hDss != NULL, "LoadLibraryA(dssenh.dll)");
    if (!hDss) return;

    typedef BOOL (WINAPI *CPAcq_t)(ULONG_PTR *, const char *, DWORD, void *);
    typedef BOOL (WINAPI *CPRel_t)(ULONG_PTR, DWORD);
    typedef BOOL (WINAPI *CPGen_t)(ULONG_PTR, ALG_ID, DWORD, ULONG_PTR *);
    typedef BOOL (WINAPI *CPSetK_t)(ULONG_PTR, ULONG_PTR, DWORD, const BYTE *, DWORD);
    typedef BOOL (WINAPI *CPDesK_t)(ULONG_PTR, ULONG_PTR);
    typedef BOOL (WINAPI *CPCrH_t)(ULONG_PTR, ALG_ID, ULONG_PTR, DWORD, ULONG_PTR *);
    typedef BOOL (WINAPI *CPSetH_t)(ULONG_PTR, ULONG_PTR, DWORD, const BYTE *, DWORD);
    typedef BOOL (WINAPI *CPDesH_t)(ULONG_PTR, ULONG_PTR);

    CPAcq_t pAcq = (CPAcq_t)GetProcAddress(hDss, "CPAcquireContext");
    CPRel_t pRel = (CPRel_t)GetProcAddress(hDss, "CPReleaseContext");
    CPGen_t pGen = (CPGen_t)GetProcAddress(hDss, "CPGenKey");
    CPSetK_t pSetK = (CPSetK_t)GetProcAddress(hDss, "CPSetKeyParam");
    CPDesK_t pDesK = (CPDesK_t)GetProcAddress(hDss, "CPDestroyKey");
    CPCrH_t pCrH = (CPCrH_t)GetProcAddress(hDss, "CPCreateHash");
    CPSetH_t pSetH = (CPSetH_t)GetProcAddress(hDss, "CPSetHashParam");
    CPDesH_t pDesH = (CPDesH_t)GetProcAddress(hDss, "CPDestroyHash");
    if (!pAcq || !pRel || !pGen || !pSetK || !pDesK || !pCrH || !pSetH || !pDesH) return;

    ULONG_PTR prov = 0;
    CHECK(pAcq(&prov, NULL, CRYPT_VERIFYCONTEXT, NULL), "dssenh CPAcquireContext");
    if (!prov) return;

    ULONG_PTR key = 0;
    if (pGen(prov, CALG_3DES, 0, &key)) {
        BYTE iv[8] = {1,2,3,4,5,6,7,8};
        CHECK(pSetK(prov, key, KP_IV, iv, 0), "dssenh CPSetKeyParam KP_IV valid");
        CHECK(!pSetK(prov, key, KP_IV, g_noaccess_page, 0), "dssenh CPSetKeyParam KP_IV NOACCESS");
        CHECK(!pSetK(prov, key, KP_MODE, g_noaccess_page, 0), "dssenh CPSetKeyParam KP_MODE NOACCESS");
        pDesK(prov, key);
    }

    ULONG_PTR hash = 0;
    if (pCrH(prov, CALG_SHA1, 0, 0, &hash)) {
        BYTE dig[20];
        memset(dig, 0x5A, sizeof(dig));
        CHECK(pSetH(prov, hash, HP_HASHVAL, dig, 0), "dssenh CPSetHashParam HP_HASHVAL valid");
        CHECK(!pSetH(prov, hash, HP_HASHVAL, g_noaccess_page, 0), "dssenh CPSetHashParam HP_HASHVAL NOACCESS");
        pDesH(prov, hash);
    }
    pRel(prov, 0);
}

/* 3. dhcpcsvc.cpp: McastRequestAddress / McastRenewAddress / McastReleaseAddress */
static void test_dhcpcsvc_h77(void)
{
    HMODULE hDhcp = LoadLibraryA("dhcpcsvc.dll");
    CHECK(hDhcp != NULL, "LoadLibraryA(dhcpcsvc.dll)");
    if (!hDhcp) return;

    typedef struct { BYTE *ClientUID; DWORD ClientUIDLength; } MCAST_CLIENT_UID_T;
    typedef union { DWORD IpAddrV4; DWORD IpAddrV6[4]; } IPNG_ADDR_T;
    typedef struct { IPNG_ADDR_T ScopeID; IPNG_ADDR_T Interface; IPNG_ADDR_T ServerID; } MCAST_SCOPE_CTX_T;
    typedef struct {
        LONG LeaseStartTime; LONG MaxLeaseStartTime; DWORD LeaseDuration; DWORD MinLeaseDuration;
        IPNG_ADDR_T ServerAddress; WORD MinAddrCount; WORD AddrCount; BYTE *pAddrBuf;
    } MCAST_LEASE_REQ_T;
    typedef struct {
        LONG LeaseStartTime; LONG LeaseEndTime; IPNG_ADDR_T ServerAddress; WORD AddrCount; BYTE *pAddrBuf;
    } MCAST_LEASE_RESP_T;

    typedef DWORD (WINAPI *McastStartup_t)(DWORD *);
    typedef void (WINAPI *McastCleanup_t)(void);
    typedef DWORD (WINAPI *McastReq_t)(USHORT, MCAST_CLIENT_UID_T *, MCAST_SCOPE_CTX_T *, MCAST_LEASE_REQ_T *, MCAST_LEASE_RESP_T *);
    typedef DWORD (WINAPI *McastRen_t)(USHORT, MCAST_CLIENT_UID_T *, MCAST_LEASE_REQ_T *, MCAST_LEASE_RESP_T *);
    typedef DWORD (WINAPI *McastRel_t)(USHORT, MCAST_CLIENT_UID_T *, MCAST_LEASE_REQ_T *);

    McastStartup_t pStart = (McastStartup_t)GetProcAddress(hDhcp, "McastApiStartup");
    McastCleanup_t pClean = (McastCleanup_t)GetProcAddress(hDhcp, "McastApiCleanup");
    McastReq_t pReq = (McastReq_t)GetProcAddress(hDhcp, "McastRequestAddress");
    McastRen_t pRen = (McastRen_t)GetProcAddress(hDhcp, "McastRenewAddress");
    McastRel_t pRel = (McastRel_t)GetProcAddress(hDhcp, "McastReleaseAddress");
    CHECK(pStart && pClean && pReq && pRen && pRel, "dhcpcsvc mcast exports present");
    if (!pStart || !pClean || !pReq || !pRen || !pRel) return;

    DWORD ver = 1;
    CHECK(pStart(&ver) == 0, "McastApiStartup");

    BYTE uid_bytes[8] = {0xDE,0xAD,0xBE,0xEF,0x01,0x02,0x03,0x04};
    MCAST_CLIENT_UID_T uid = { uid_bytes, sizeof(uid_bytes) };
    MCAST_SCOPE_CTX_T ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.ScopeID.IpAddrV4 = 0x0100FFEFu; /* 239.255.0.1 */

    BYTE addrs[4] = {0};
    MCAST_LEASE_REQ_T req;
    memset(&req, 0, sizeof(req));
    req.LeaseDuration = 600;
    req.AddrCount = 1;
    req.MinAddrCount = 1;
    MCAST_LEASE_RESP_T resp;
    memset(&resp, 0, sizeof(resp));
    resp.pAddrBuf = addrs;

    /* Bad UID pointer must fail cleanly without AV */
    MCAST_CLIENT_UID_T bad_uid = { g_noaccess_page, 8 };
    CHECK(pReq(2 /* AF_INET */, &bad_uid, &ctx, &req, &resp) == ERROR_INVALID_PARAMETER,
          "McastRequestAddress bad UID");

    /* Valid request */
    CHECK(pReq(2, &uid, &ctx, &req, &resp) == 0 && resp.AddrCount == 1,
          "McastRequestAddress valid");

    /* Renew with read-only pAddrBuf must fail cleanly without AV */
    req.pAddrBuf = addrs;
    MCAST_LEASE_RESP_T ro_resp = resp;
    ro_resp.pAddrBuf = g_ro_page;
    CHECK(pRen(2, &uid, &req, &ro_resp) == ERROR_INVALID_PARAMETER,
          "McastRenewAddress RO pAddrBuf");

    /* Valid renew */
    BYTE renew_addrs[4] = {0};
    resp.pAddrBuf = renew_addrs;
    CHECK(pRen(2, &uid, &req, &resp) == 0 && memcmp(renew_addrs, addrs, 4) == 0,
          "McastRenewAddress valid");

    /* Release with bad pAddrBuf fails cleanly, then valid release succeeds */
    MCAST_LEASE_REQ_T bad_rel = req;
    bad_rel.pAddrBuf = g_noaccess_page;
    CHECK(pRel(2, &uid, &bad_rel) == ERROR_INVALID_PARAMETER, "McastReleaseAddress bad pAddrBuf");
    CHECK(pRel(2, &uid, &req) == 0, "McastReleaseAddress valid");
    pClean();
}

/* 4. shobj.cpp: CreateBoundaryDescriptorA + CreatePrivateNamespaceW */
static void test_shobj_h77(void)
{
    HMODULE hK32 = GetModuleHandleA("kernel32.dll");
    typedef HANDLE (WINAPI *CBD_A_t)(LPCSTR, ULONG);
    typedef void (WINAPI *DBD_t)(HANDLE);
    typedef HANDLE (WINAPI *CPN_W_t)(LPSECURITY_ATTRIBUTES, PVOID, LPCWSTR);
    typedef BOOLEAN (WINAPI *ClosePN_t)(HANDLE, ULONG);

    CBD_A_t pCbdA = (CBD_A_t)GetProcAddress(hK32, "CreateBoundaryDescriptorA");
    DBD_t pDbd = (DBD_t)GetProcAddress(hK32, "DeleteBoundaryDescriptor");
    CPN_W_t pCpnW = (CPN_W_t)GetProcAddress(hK32, "CreatePrivateNamespaceW");
    ClosePN_t pClosePn = (ClosePN_t)GetProcAddress(hK32, "ClosePrivateNamespace");
    if (!pCbdA || !pDbd || !pCpnW || !pClosePn) return;

    SetLastError(0);
    CHECK(pCbdA((LPCSTR)g_noaccess_page, 0) == NULL && GetLastError() == ERROR_NOACCESS,
          "CreateBoundaryDescriptorA NOACCESS err=%lu", (unsigned long)GetLastError());

    HANDLE bd = pCbdA("H77Av2TestBD", 0);
    CHECK(bd != NULL, "CreateBoundaryDescriptorA valid err=%lu", (unsigned long)GetLastError());
    if (bd) {
        SetLastError(0);
        CHECK(pCpnW(NULL, bd, (LPCWSTR)g_noaccess_page) == NULL && GetLastError() == ERROR_NOACCESS,
              "CreatePrivateNamespaceW NOACCESS alias err=%lu", (unsigned long)GetLastError());

        HANDLE ns = pCpnW(NULL, bd, L"H77Av2Ns");
        CHECK(ns != NULL, "CreatePrivateNamespaceW valid err=%lu", (unsigned long)GetLastError());
        if (ns) pClosePn(ns, 1 /* PRIVATE_NAMESPACE_FLAG_DESTROY */);
        pDbd(bd);
    }
}

/* 5. comctl32.cpp: EnumMRUListA/W RO buffer + DrawShadowText >65536W */
static void test_comctl32_h77(void)
{
    HMODULE hCc = LoadLibraryA("comctl32.dll");
    CHECK(hCc != NULL, "LoadLibraryA(comctl32.dll)");
    if (!hCc) return;

    typedef struct {
        DWORD cbSize;
        UINT uMax;
        UINT fFlags;
        HKEY hKey;
        const char *lpszSubKey;
        void *lpfnCompare;
    } MRUINFOA_T;
    typedef HANDLE (WINAPI *CreateMRUA_t)(const MRUINFOA_T *);
    typedef void (WINAPI *FreeMRU_t)(HANDLE);
    typedef int (WINAPI *AddMRUA_t)(HANDLE, LPCSTR);
    typedef int (WINAPI *EnumMRUA_t)(HANDLE, int, void *, UINT);

    CreateMRUA_t pCreate = (CreateMRUA_t)GetProcAddress(hCc, "CreateMRUListA");
    FreeMRU_t pFree = (FreeMRU_t)GetProcAddress(hCc, "FreeMRUList");
    AddMRUA_t pAdd = (AddMRUA_t)GetProcAddress(hCc, "AddMRUStringA");
    EnumMRUA_t pEnum = (EnumMRUA_t)GetProcAddress(hCc, "EnumMRUListA");
    if (pCreate && pFree && pAdd && pEnum) {
        MRUINFOA_T mi;
        memset(&mi, 0, sizeof(mi));
        mi.cbSize = sizeof(mi);
        mi.uMax = 8;
        mi.fFlags = 0;
        mi.hKey = HKEY_CURRENT_USER;
        mi.lpszSubKey = "Software\\TitaniaTestH77Mru";
        HANDLE mru = pCreate(&mi);
        CHECK(mru != NULL, "CreateMRUListA");
        if (mru) {
            CHECK(pAdd(mru, "hello_h77") >= 0, "AddMRUStringA");
            char buf[64] = {0};
            int n = pEnum(mru, 0, buf, sizeof(buf));
            CHECK(n == 9 && strcmp(buf, "hello_h77") == 0, "EnumMRUListA valid n=%d buf='%s'", n, buf);
            CHECK(pEnum(mru, 0, g_ro_page, 32) == -1, "EnumMRUListA RO page returns -1");
            pFree(mru);
        }
    }

    typedef int (WINAPI *DrawShadowText_t)(HDC, LPCWSTR, UINT, RECT *, DWORD, COLORREF, COLORREF, int, int);
    DrawShadowText_t pDst = (DrawShadowText_t)GetProcAddress(hCc, "DrawShadowText");
    if (pDst) {
        HDC hdc = CreateCompatibleDC(NULL);
        if (hdc) {
            RECT rc = {0, 0, 200, 50};
            CHECK(pDst(hdc, L"Hello", (UINT)-1, &rc, 0x400 /* DT_CALCRECT */, 0, 0, 1, 1) > 0,
                  "DrawShadowText DT_CALCRECT valid");
            CHECK(pDst(hdc, L"Hello", (UINT)-1, (RECT *)g_ro_page, 0x400 /* DT_CALCRECT */, 0, 0, 1, 1) == 0,
                  "DrawShadowText DT_CALCRECT RO rect");
            CHECK(pDst(hdc, (LPCWSTR)g_noaccess_page, (UINT)-1, &rc, 0x400, 0, 0, 1, 1) == 0,
                  "DrawShadowText NOACCESS text");
            DeleteDC(hdc);
        }
    }
}

/* 6. prntvpt.cpp: GetSchemaVersionThunk >1024W & NOACCESS */
static void test_prntvpt_h77(void)
{
    HMODULE hPt = LoadLibraryA("prntvpt.dll");
    CHECK(hPt != NULL, "LoadLibraryA(prntvpt.dll)");
    if (!hPt) return;

    typedef DWORD (WINAPI *Gsv_t)(const WCHAR *);
    Gsv_t pGsv = (Gsv_t)GetProcAddress(hPt, "GetSchemaVersionThunk");
    CHECK(pGsv != NULL, "GetSchemaVersionThunk present");
    if (!pGsv) return;

    CHECK(pGsv((const WCHAR *)g_noaccess_page) == 0, "GetSchemaVersionThunk NOACCESS");
    /* >1024 WCHAR printer name (was capped at 1024) must not crash */
    WCHAR *long_name = (WCHAR *)malloc(3000 * sizeof(WCHAR));
    if (long_name) {
        for (int i = 0; i < 2999; i++) long_name[i] = L'P';
        long_name[2999] = 0;
        CHECK(pGsv(long_name) == 0, "GetSchemaVersionThunk 2999-WCHAR unknown printer returns 0");
        free(long_name);
    }
}

/* 7. shlwapi_ext.cpp: FixSlashesAndColonW >32768W, guard-page boundary, RO page */
static void test_shlwapi_h77(void)
{
    HMODULE hSh = LoadLibraryA("shlwapi.dll");
    CHECK(hSh != NULL, "LoadLibraryA(shlwapi.dll)");
    if (!hSh) return;

    typedef void (WINAPI *FixSlashes_t)(WCHAR *);
    FixSlashes_t pFix = (FixSlashes_t)GetProcAddress(hSh, "FixSlashesAndColonW");
    CHECK(pFix != NULL, "FixSlashesAndColonW present");
    if (!pFix) return;

    /* Normal path */
    WCHAR p1[] = L"C:/dir1/dir2/file.txt";
    pFix(p1);
    CHECK(wcscmp(p1, L"C:\\dir1\\dir2\\file.txt") == 0, "FixSlashesAndColonW normal");

    /* >32768 WCHAR path with '/' past index 32768 (was artificially capped at 32768) */
    const size_t N = 40000;
    WCHAR *big = (WCHAR *)malloc((N + 1) * sizeof(WCHAR));
    CHECK(big != NULL, "alloc 40k WCHAR");
    if (big) {
        for (size_t i = 0; i < N; i++) big[i] = (i % 100 == 50) ? L'/' : L'a';
        big[N] = 0;
        pFix(big);
        CHECK(big[50] == L'\\' && big[35050] == L'\\' && big[39950] == L'\\' && big[N] == 0,
              "FixSlashesAndColonW >32768W converts tail slashes");
        free(big);
    }

    /* String terminating right before a PAGE_NOACCESS page must NOT fault */
    BYTE *two = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (two) {
        DWORD oldp = 0;
        VirtualProtect(two + 4096, 4096, PAGE_NOACCESS, &oldp);
        WCHAR *edge = (WCHAR *)(two + 4096 - 12); /* 6 WCHARs before guard page */
        edge[0] = L'a'; edge[1] = L'/'; edge[2] = L'b'; edge[3] = L'/'; edge[4] = L'c'; edge[5] = 0;
        pFix(edge);
        CHECK(edge[1] == L'\\' && edge[3] == L'\\' && edge[5] == 0,
              "FixSlashesAndColonW page-edge NUL without over-read");
        VirtualFree(two, 0, MEM_RELEASE);
    }

    /* Read-only page with '/' and NOACCESS pointer must not crash */
    BYTE *ro_slash = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (ro_slash) {
        WCHAR *ws = (WCHAR *)ro_slash;
        ws[0] = L'a'; ws[1] = L'/'; ws[2] = L'b'; ws[3] = 0;
        DWORD oldp = 0;
        VirtualProtect(ro_slash, 4096, PAGE_READONLY, &oldp);
        pFix(ws);
        CHECK(ws[1] == L'/', "FixSlashesAndColonW RO page safe no-op");
        VirtualFree(ro_slash, 0, MEM_RELEASE);
    }
    pFix((WCHAR *)g_noaccess_page);
    CHECK(1, "FixSlashesAndColonW NOACCESS safe");
}

/* 8. schannel.cpp: SspiPrepareForCredWrite >32767W target & NOACCESS */
static void test_schannel_h77(void)
{
    HMODULE hSec = LoadLibraryA("secur32.dll");
    CHECK(hSec != NULL, "LoadLibraryA(secur32.dll)");
    if (!hSec) return;

    typedef LONG (WINAPI *Enc_t)(const WCHAR *, const WCHAR *, const WCHAR *, void **);
    typedef void (WINAPI *FreeId_t)(void *);
    typedef void (WINAPI *LocFree_t)(void *);
    typedef LONG (WINAPI *Prep_t)(void *, const WCHAR *, ULONG *, const WCHAR **, const WCHAR **, BYTE **, ULONG *);

    Enc_t pEnc = (Enc_t)GetProcAddress(hSec, "SspiEncodeStringsAsAuthIdentity");
    FreeId_t pFreeId = (FreeId_t)GetProcAddress(hSec, "SspiFreeAuthIdentity");
    LocFree_t pLocFree = (LocFree_t)GetProcAddress(hSec, "SspiLocalFree");
    Prep_t pPrep = (Prep_t)GetProcAddress(hSec, "SspiPrepareForCredWrite");
    if (!pEnc || !pFreeId || !pLocFree || !pPrep) return;

    void *id = NULL;
    CHECK(pEnc(L"alice", L"CORP", L"secret", &id) == 0 && id != NULL, "SspiEncodeStringsAsAuthIdentity");
    if (!id) return;

    ULONG ctype = 0, bsz = 0;
    const WCHAR *ot = NULL, *ou = NULL;
    BYTE *ob = NULL;

    /* Bad target pointer fails cleanly */
    CHECK(pPrep(id, (const WCHAR *)g_noaccess_page, &ctype, &ot, &ou, &ob, &bsz) != 0,
          "SspiPrepareForCredWrite NOACCESS target");

    /* >32767 WCHAR target (was truncated at 32767) preserved in full */
    const size_t TLEN = 35000;
    WCHAR *long_tgt = (WCHAR *)malloc((TLEN + 1) * sizeof(WCHAR));
    if (long_tgt) {
        for (size_t i = 0; i < TLEN; i++) long_tgt[i] = (i == TLEN - 1) ? L'Z' : L't';
        long_tgt[TLEN] = 0;
        LONG st = pPrep(id, long_tgt, &ctype, &ot, &ou, &ob, &bsz);
        CHECK(st == 0 && ot != NULL && wcslen(ot) == TLEN && ot[TLEN - 1] == L'Z',
              "SspiPrepareForCredWrite 35000W target st=0x%lx len=%lu",
              (unsigned long)st, ot ? (unsigned long)wcslen(ot) : 0ul);
        CHECK(ou != NULL && wcscmp(ou, L"CORP\\alice") == 0, "SspiPrepareForCredWrite full_user");
        if (ot) pLocFree((void *)ot);
        if (ou) pLocFree((void *)ou);
        if (ob) pLocFree(ob);
        free(long_tgt);
    }
    pFreeId(id);
}

/* 9. etw.cpp: EventActivityIdControl (lock-free salt) & EnumerateTraceGuids */
static void test_etw_h77(void)
{
    HMODULE hAdv = LoadLibraryA("advapi32.dll");
    CHECK(hAdv != NULL, "LoadLibraryA(advapi32.dll)");
    if (!hAdv) return;

    typedef ULONG (WINAPI *Eaic_t)(ULONG, GUID *);
    typedef ULONG (WINAPI *Etg_t)(void **, ULONG, ULONG *);
    typedef ULONG (WINAPI *EvReg_t)(const GUID *, void *, void *, ULONGLONG *);
    typedef ULONG (WINAPI *EvUnreg_t)(ULONGLONG);
    Eaic_t pEaic = (Eaic_t)GetProcAddress(hAdv, "EventActivityIdControl");
    Etg_t pEtg = (Etg_t)GetProcAddress(hAdv, "EnumerateTraceGuids");
    EvReg_t pReg = (EvReg_t)GetProcAddress(hAdv, "EventRegister");
    EvUnreg_t pUnreg = (EvUnreg_t)GetProcAddress(hAdv, "EventUnregister");

    if (pEaic) {
        GUID g1, g2;
        memset(&g1, 0, sizeof(g1));
        memset(&g2, 0, sizeof(g2));
        CHECK(pEaic(3 /* EVENT_ACTIVITY_CTRL_CREATE_ID */, &g1) == 0 &&
              pEaic(3, &g2) == 0 && memcmp(&g1, &g2, sizeof(GUID)) != 0,
              "EventActivityIdControl creates distinct GUIDs");
    }
    if (pEtg) {
        ULONGLONG reg_h = 0;
        GUID prov_g = { 0x77001122, 0x3344, 0x5566, {1,2,3,4,5,6,7,8} };
        if (pReg) (void)pReg(&prov_g, NULL, NULL, &reg_h);

        ULONG cnt = 0;
        ULONG rc = pEtg(NULL, 0, &cnt);
        CHECK(rc == ERROR_SUCCESS || rc == ERROR_MORE_DATA, "EnumerateTraceGuids count=0 rc=%lu", (unsigned long)rc);
        CHECK(pEtg((void **)g_noaccess_page, 1, &cnt) == ERROR_INVALID_PARAMETER,
              "EnumerateTraceGuids NOACCESS arr");
        void *ro_ptrs[1] = { g_ro_page };
        CHECK(pEtg(ro_ptrs, 1, &cnt) == ERROR_INVALID_PARAMETER,
              "EnumerateTraceGuids RO element");
        CHECK(pEtg(NULL, 0, (ULONG *)g_ro_page) == ERROR_INVALID_PARAMETER,
              "EnumerateTraceGuids RO ret");
        if (pUnreg && reg_h) pUnreg(reg_h);
    }
}

/* 10. snmp_net_ext.cpp (mprapi.dll): locked STL mutations & peek/poke safety */
static void test_mprapi_h77(void)
{
    HMODULE hMpr = LoadLibraryA("mprapi.dll");
    CHECK(hMpr != NULL, "LoadLibraryA(mprapi.dll)");
    if (!hMpr) return;

    typedef DWORD (WINAPI *SrvConn_t)(LPWSTR, HANDLE *);
    typedef void  (WINAPI *SrvDisc_t)(HANDLE);
    typedef DWORD (WINAPI *BufFree_t)(void *);
    typedef DWORD (WINAPI *TrCreate_t)(HANDLE, DWORD, LPWSTR, const BYTE *, DWORD, const BYTE *, DWORD, LPWSTR, HANDLE *);
    typedef DWORD (WINAPI *TrGet_t)(HANDLE, HANDLE, BYTE **, DWORD *, BYTE **, DWORD *, WCHAR **);
    typedef DWORD (WINAPI *TrEnum_t)(HANDLE, DWORD, BYTE **, DWORD, DWORD *, DWORD *, DWORD *);
    typedef DWORD (WINAPI *IfCreate_t)(HANDLE, DWORD, BYTE *, HANDLE *);
    typedef DWORD (WINAPI *IfEnum_t)(HANDLE, DWORD, BYTE **, DWORD, DWORD *, DWORD *, DWORD *);
    typedef DWORD (WINAPI *IfTrAdd_t)(HANDLE, HANDLE, DWORD, const WCHAR *, const BYTE *, DWORD, HANDLE *);
    typedef DWORD (WINAPI *IfTrGet_t)(HANDLE, HANDLE, HANDLE, BYTE **, DWORD *);
    typedef DWORD (WINAPI *IfTrEnum_t)(HANDLE, HANDLE, DWORD, BYTE **, DWORD, DWORD *, DWORD *, DWORD *);
    typedef DWORD (WINAPI *DevSet_t)(HANDLE, HANDLE, DWORD, DWORD, BYTE *);
    typedef DWORD (WINAPI *DevGet_t)(HANDLE, HANDLE, DWORD, DWORD, BYTE **);
    typedef DWORD (WINAPI *IpInIpCr_t)(const WCHAR *, const void *);
    typedef DWORD (WINAPI *IpInIpEn_t)(const WCHAR *, BYTE **, DWORD *);
    typedef DWORD (WINAPI *IpInIpDel_t)(const WCHAR *, const BYTE *);

    SrvConn_t pConn = (SrvConn_t)GetProcAddress(hMpr, "MprConfigServerConnect");
    SrvDisc_t pDisc = (SrvDisc_t)GetProcAddress(hMpr, "MprConfigServerDisconnect");
    BufFree_t pFree = (BufFree_t)GetProcAddress(hMpr, "MprConfigBufferFree");
    TrCreate_t pTrCr = (TrCreate_t)GetProcAddress(hMpr, "MprConfigTransportCreate");
    TrGet_t pTrGet = (TrGet_t)GetProcAddress(hMpr, "MprConfigTransportGetInfo");
    TrEnum_t pTrEnum = (TrEnum_t)GetProcAddress(hMpr, "MprConfigTransportEnum");
    IfCreate_t pIfCr = (IfCreate_t)GetProcAddress(hMpr, "MprConfigInterfaceCreate");
    IfEnum_t pIfEnum = (IfEnum_t)GetProcAddress(hMpr, "MprConfigInterfaceEnum");
    IfTrAdd_t pIfTrAdd = (IfTrAdd_t)GetProcAddress(hMpr, "MprConfigInterfaceTransportAdd");
    IfTrGet_t pIfTrGet = (IfTrGet_t)GetProcAddress(hMpr, "MprConfigInterfaceTransportGetInfo");
    IfTrEnum_t pIfTrEnum = (IfTrEnum_t)GetProcAddress(hMpr, "MprConfigInterfaceTransportEnum");
    DevSet_t pDevSet = (DevSet_t)GetProcAddress(hMpr, "MprAdminInterfaceDeviceSetInfo");
    DevGet_t pDevGet = (DevGet_t)GetProcAddress(hMpr, "MprAdminInterfaceDeviceGetInfo");
    IpInIpCr_t pIpCr = (IpInIpCr_t)GetProcAddress(hMpr, "MprSetupIpInIpInterfaceFriendlyNameCreate");
    IpInIpEn_t pIpEn = (IpInIpEn_t)GetProcAddress(hMpr, "MprSetupIpInIpInterfaceFriendlyNameEnum");
    IpInIpDel_t pIpDel = (IpInIpDel_t)GetProcAddress(hMpr, "MprSetupIpInIpInterfaceFriendlyNameDelete");
    if (!pConn || !pDisc || !pFree || !pTrCr || !pTrGet || !pTrEnum || !pIfCr || !pIfEnum ||
        !pIfTrAdd || !pIfTrGet || !pIfTrEnum || !pDevSet || !pDevGet || !pIpCr || !pIpEn || !pIpDel)
        return;

    HANDLE hSrv = NULL;
    CHECK(pConn(NULL, &hSrv) == 0 && hSrv != NULL, "MprConfigServerConnect");
    if (!hSrv) return;

    BYTE ginfo[4] = {1,2,3,4};
    HANDLE hTr = NULL;
    CHECK(pTrCr(hSrv, 0x7701, L"H77Tr", g_noaccess_page, 4, NULL, 0, L"tr.dll", &hTr) == ERROR_INVALID_PARAMETER,
          "MprConfigTransportCreate NOACCESS gInfo");
    CHECK(pTrCr(hSrv, 0x7701, L"H77Tr", ginfo, 4, NULL, 0, L"tr.dll", &hTr) == 0 && hTr != NULL,
          "MprConfigTransportCreate valid");
    if (hTr) {
        BYTE *outG = NULL; DWORD outGSz = 0; WCHAR *outDll = NULL;
        CHECK(pTrGet(hSrv, hTr, &outG, &outGSz, NULL, NULL, &outDll) == 0 && outGSz == 4 &&
              outG && memcmp(outG, ginfo, 4) == 0 && outDll && wcscmp(outDll, L"tr.dll") == 0,
              "MprConfigTransportGetInfo valid");
        if (outG) pFree(outG);
        if (outDll) pFree(outDll);
    }
    BYTE *trBuf = NULL; DWORD trRead = 0, trTot = 0;
    CHECK(pTrEnum(hSrv, 0, &trBuf, (DWORD)-1, &trRead, &trTot, NULL) == 0 && trRead >= 1 && trBuf != NULL,
          "MprConfigTransportEnum valid");
    if (trBuf) pFree(trBuf);

    struct { WCHAR wszInterfaceName[257]; HANDLE hInterface; BOOL fEnabled; DWORD dwIfType; DWORD dwConnectionState; DWORD fUnReachabilityReasons; DWORD dwLastError; } if0;
    memset(&if0, 0, sizeof(if0));
    wcscpy(if0.wszInterfaceName, L"H77If0");
    if0.fEnabled = TRUE;
    HANDLE hIf = NULL;
    CHECK(pIfCr(hSrv, 0, (BYTE *)&if0, &hIf) == 0 && hIf != NULL, "MprConfigInterfaceCreate valid");
    if (hIf) {
        BYTE *ifBuf = NULL; DWORD ifRead = 0, ifTot = 0;
        CHECK(pIfEnum(hSrv, 0, &ifBuf, (DWORD)-1, &ifRead, &ifTot, NULL) == 0 && ifRead >= 1 && ifBuf != NULL,
              "MprConfigInterfaceEnum valid");
        if (ifBuf) pFree(ifBuf);

        HANDLE hIfTr = NULL;
        CHECK(pIfTrAdd(hSrv, hIf, 0x7701, L"IP", g_noaccess_page, 4, &hIfTr) == ERROR_INVALID_PARAMETER,
              "MprConfigInterfaceTransportAdd NOACCESS info");
        CHECK(pIfTrAdd(hSrv, hIf, 0x7701, L"IP", ginfo, 4, &hIfTr) == 0 && hIfTr != NULL,
              "MprConfigInterfaceTransportAdd valid");
        if (hIfTr) {
            BYTE *itOut = NULL; DWORD itSz = 0;
            CHECK(pIfTrGet(hSrv, hIf, hIfTr, &itOut, &itSz) == 0 && itSz == 4 && itOut && memcmp(itOut, ginfo, 4) == 0,
                  "MprConfigInterfaceTransportGetInfo valid");
            if (itOut) pFree(itOut);
        }
        BYTE *itBuf = NULL; DWORD itRead = 0, itTot = 0;
        CHECK(pIfTrEnum(hSrv, hIf, 0, &itBuf, (DWORD)-1, &itRead, &itTot, NULL) == 0 && itRead >= 1 && itBuf != NULL,
              "MprConfigInterfaceTransportEnum valid");
        if (itBuf) pFree(itBuf);

        BYTE devBuf[290];
        memset(devBuf, 0xAB, sizeof(devBuf));
        CHECK(pDevSet(hSrv, hIf, 0, 0, g_noaccess_page) == ERROR_INVALID_PARAMETER,
              "MprAdminInterfaceDeviceSetInfo NOACCESS");
        CHECK(pDevSet(hSrv, hIf, 0, 0, devBuf) == 0, "MprAdminInterfaceDeviceSetInfo valid");
        BYTE *devOut = NULL;
        CHECK(pDevGet(hSrv, hIf, 0, 0, &devOut) == 0 && devOut && memcmp(devOut, devBuf, 290) == 0,
              "MprAdminInterfaceDeviceGetInfo valid");
        if (devOut) pFree(devOut);
    }

    struct { WCHAR wszFriendlyName[257]; GUID Guid; } ip0;
    memset(&ip0, 0, sizeof(ip0));
    wcscpy(ip0.wszFriendlyName, L"H77Tunnel");
    ip0.Guid.Data1 = 0x77AA0001u;
    CHECK(pIpCr(NULL, &ip0) == 0, "MprSetupIpInIpInterfaceFriendlyNameCreate");
    BYTE *ipBuf = NULL; DWORD ipRead = 0;
    CHECK(pIpEn(NULL, &ipBuf, &ipRead) == 0 && ipRead >= 1 && ipBuf != NULL,
          "MprSetupIpInIpInterfaceFriendlyNameEnum");
    if (ipBuf) pFree(ipBuf);
    CHECK(pIpDel(NULL, (const BYTE *)&ip0.Guid) == 0, "MprSetupIpInIpInterfaceFriendlyNameDelete");

    pDisc(hSrv);
}

/* 11. gdi_font_emf_ext.cpp & gdiplus_text.cpp & pdh.cpp */
static void test_gdi_gdip_pdh_h77(void)
{
    /* gdi_font_emf_ext.cpp: UnloadNetworkFonts */
    HMODULE hGdi = GetModuleHandleA("gdi32.dll");
    typedef BOOL (WINAPI *Unf_t)(ULONG);
    Unf_t pUnf = hGdi ? (Unf_t)GetProcAddress(hGdi, "UnloadNetworkFonts") : NULL;
    if (pUnf) {
        CHECK(pUnf(0) != FALSE, "UnloadNetworkFonts");
    }

    /* gdiplus_text.cpp: GdipGetFontCollectionFamilyList on private collection */
    HMODULE hGp = LoadLibraryA("gdiplus.dll");
    if (hGp) {
        typedef struct { UINT32 GdiplusVersion; void *DebugEventCallback; BOOL SuppressBackgroundThread; BOOL SuppressExternalCodecs; } GP_IN;
        typedef int (WINAPI *GpStart_t)(ULONG_PTR *, const GP_IN *, void *);
        typedef void (WINAPI *GpShut_t)(ULONG_PTR);
        typedef int (WINAPI *GpNewPfc_t)(void **);
        typedef int (WINAPI *GpDelPfc_t)(void **);
        typedef int (WINAPI *GpList_t)(void *, INT, void **, INT *);
        GpStart_t pStart = (GpStart_t)GetProcAddress(hGp, "GdiplusStartup");
        GpShut_t pShut = (GpShut_t)GetProcAddress(hGp, "GdiplusShutdown");
        GpNewPfc_t pNew = (GpNewPfc_t)GetProcAddress(hGp, "GdipNewPrivateFontCollection");
        GpDelPfc_t pDel = (GpDelPfc_t)GetProcAddress(hGp, "GdipDeletePrivateFontCollection");
        GpList_t pList = (GpList_t)GetProcAddress(hGp, "GdipGetFontCollectionFamilyList");
        if (pStart && pShut && pNew && pDel && pList) {
            ULONG_PTR tok = 0;
            GP_IN in = { 1, NULL, FALSE, FALSE };
            if (pStart(&tok, &in, NULL) == 0) {
                void *pfc = NULL;
                if (pNew(&pfc) == 0 && pfc) {
                    void *fams[4] = {0};
                    INT found = -1;
                    CHECK(pList(pfc, 4, fams, &found) == 0 && found == 0, "GdipGetFontCollectionFamilyList empty private");
                    CHECK(pList(pfc, 4, (void **)g_ro_page, &found) != 0, "GdipGetFontCollectionFamilyList RO list");
                    pDel(&pfc);
                }
                pShut(tok);
            }
        }
    }

    /* pdh.cpp: PdhWriteRelogSample valid & NOACCESS timestamp */
    HMODULE hPdh = LoadLibraryA("pdh.dll");
    if (hPdh) {
        typedef DWORD (WINAPI *OpenQ_t)(LPCWSTR, DWORD_PTR, HANDLE *);
        typedef DWORD (WINAPI *AddC_t)(HANDLE, LPCWSTR, DWORD_PTR, HANDLE *);
        typedef DWORD (WINAPI *CloseQ_t)(HANDLE);
        typedef DWORD (WINAPI *OpenL_t)(LPCWSTR, DWORD, DWORD *, HANDLE, DWORD, LPCWSTR, HANDLE *);
        typedef DWORD (WINAPI *CloseL_t)(HANDLE, DWORD);
        typedef DWORD (WINAPI *WriteRS_t)(HANDLE, HANDLE, LONGLONG *);
        OpenQ_t pOQ = (OpenQ_t)GetProcAddress(hPdh, "PdhOpenQueryW");
        AddC_t pAC = (AddC_t)GetProcAddress(hPdh, "PdhAddCounterW");
        CloseQ_t pCQ = (CloseQ_t)GetProcAddress(hPdh, "PdhCloseQuery");
        OpenL_t pOL = (OpenL_t)GetProcAddress(hPdh, "PdhOpenLogW");
        CloseL_t pCL = (CloseL_t)GetProcAddress(hPdh, "PdhCloseLog");
        WriteRS_t pWRS = (WriteRS_t)GetProcAddress(hPdh, "PdhWriteRelogSample");
        if (pOQ && pAC && pCQ && pOL && pCL && pWRS) {
            HANDLE hQ = NULL, hC = NULL, hLog = NULL;
            if (pOQ(NULL, 0, &hQ) == 0 && hQ) {
                pAC(hQ, L"\\Processor(_Total)\\% Processor Time", 0, &hC);
                WCHAR tmpdir[MAX_PATH], logpath[MAX_PATH];
                if (GetTempPathW(MAX_PATH, tmpdir) > 0) {
                    swprintf(logpath, MAX_PATH, L"%sh77_pdh_relog_%lu.csv", tmpdir, (unsigned long)GetCurrentProcessId());
                    DWORD logType = 1 /* PDH_LOG_TYPE_CSV */;
                    if (pOL(logpath, 0x00020002 /* WRITE|CREATE_ALWAYS */, &logType, hQ, 0, NULL, &hLog) == 0 && hLog) {
                        CHECK(pWRS(hLog, hQ, (LONGLONG *)g_noaccess_page) != 0,
                              "PdhWriteRelogSample NOACCESS timestamp");
                        LONGLONG ts = 132000000000000000LL;
                        CHECK(pWRS(hLog, hQ, &ts) == 0, "PdhWriteRelogSample valid");
                        pCL(hLog, 0);
                        DeleteFileW(logpath);
                    }
                }
                pCQ(hQ);
            }
        }
    }
}

int main(void)
{
    g_ro_page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    g_noaccess_page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(g_ro_page && g_noaccess_page, "VirtualAlloc guard pages");
    if (!g_ro_page || !g_noaccess_page) return 1;
    DWORD oldp = 0;
    VirtualProtect(g_ro_page, 4096, PAGE_READONLY, &oldp);

    test_crypto_h77();
    test_dssenh_h77();
    test_dhcpcsvc_h77();
    test_shobj_h77();
    test_comctl32_h77();
    test_prntvpt_h77();
    test_shlwapi_h77();
    test_schannel_h77();
    test_etw_h77();
    test_mprapi_h77();
    test_gdi_gdip_pdh_h77();

    VirtualFree(g_ro_page, 0, MEM_RELEASE);
    VirtualFree(g_noaccess_page, 0, MEM_RELEASE);

    if (g_fails != 0) {
        fprintf(stderr, "TEST_H77_P1_AV2_1440 FAILED: %d/%d checks failed\n", g_fails, g_checks);
        return 1;
    }
    printf("TEST_H77_P1_AV2_1440 OK (%d checks)\n", g_checks);
    return 0;
}
