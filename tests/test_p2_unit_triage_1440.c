/*
 * Phase 2 Wave 2T (w1440-p2-unit-triage-fix): dual-arch Win11 26100 parity regression test
 * Pins all 4 triaged unit-test contracts across x86_64 and i386:
 *   1. mscms!TranslateBitmapBits: BM_xRGBQUADS / BM_xBGRQUADS zero the unused x padding byte.
 *   2. adsldp!ADSystemInfo + secur32!GetUserNameExW/GetComputerObjectNameW: non-domain-joined
 *      NameFullyQualifiedDN error codes and NameSamCompatible/NameDisplay queries.
 *   3. inetmib1!SnmpExtensionInit/InitEx/Query: 1.3.6.1.2.1.1 (len 7) first region and
 *      loopback-safe MIB-II GETNEXT tables under --unshare-net.
 *   4. shell32!SHFileOperationA/W: dual-arch packed SHFILEOPSTRUCT layout + FOF_ALLOWUNDO trash.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <ole2.h>
#include <oleauto.h>
#include <shellapi.h>
#include <snmp.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

static int g_pass = 0, g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

/* ---- 1. mscms!TranslateBitmapBits BM_xRGBQUADS / BM_xBGRQUADS padding byte = 0 ---- */
typedef struct {
    DWORD dwType;
    PVOID pProfileData;
    DWORD cbDataSize;
} T_PROFILE;

static void test_mscms_xquad_padding(void)
{
    HMODULE m = LoadLibraryA("mscms.dll");
    CHECK(m != NULL, "LoadLibraryA(mscms.dll)");
    if (!m) return;

    typedef BOOL   (WINAPI *pCreateFromLcsW)(const LOGCOLORSPACEW *, BYTE **);
    typedef HANDLE (WINAPI *pOpenW)(const T_PROFILE *, DWORD, DWORD, DWORD);
    typedef BOOL   (WINAPI *pClose)(HANDLE);
    typedef HANDLE (WINAPI *pCreateXformW)(const LOGCOLORSPACEW *, HANDLE, HANDLE, DWORD);
    typedef BOOL   (WINAPI *pDelXform)(HANDLE);
    typedef BOOL   (WINAPI *pTransBits)(HANDLE, void *, DWORD, DWORD, DWORD, DWORD, void *, DWORD, DWORD, void *, LPARAM);

    pCreateFromLcsW pFromLcs = (pCreateFromLcsW)(void *)GetProcAddress(m, "CreateProfileFromLogColorSpaceW");
    pOpenW pOpen = (pOpenW)(void *)GetProcAddress(m, "OpenColorProfileW");
    pClose pCloseFn = (pClose)(void *)GetProcAddress(m, "CloseColorProfile");
    pCreateXformW pXform = (pCreateXformW)(void *)GetProcAddress(m, "CreateColorTransformW");
    pDelXform pDel = (pDelXform)(void *)GetProcAddress(m, "DeleteColorTransform");
    pTransBits pTrans = (pTransBits)(void *)GetProcAddress(m, "TranslateBitmapBits");
    CHECK(pFromLcs && pOpen && pCloseFn && pXform && pDel && pTrans, "mscms exports");
    if (!pFromLcs || !pOpen || !pCloseFn || !pXform || !pDel || !pTrans) return;

    LOGCOLORSPACEW lcs;
    memset(&lcs, 0, sizeof(lcs));
    lcs.lcsSignature = 0x50534F43u;
    lcs.lcsVersion = 0x400u;
    lcs.lcsSize = sizeof(lcs);
    lcs.lcsCSType = LCS_CALIBRATED_RGB;
    lcs.lcsEndpoints.ciexyzRed.ciexyzX = 0x28F5C28F;
    lcs.lcsEndpoints.ciexyzRed.ciexyzY = 0x1547AE14;
    lcs.lcsEndpoints.ciexyzRed.ciexyzZ = 0x01EB851F;
    lcs.lcsEndpoints.ciexyzGreen.ciexyzX = 0x13333333;
    lcs.lcsEndpoints.ciexyzGreen.ciexyzY = 0x26666666;
    lcs.lcsEndpoints.ciexyzGreen.ciexyzZ = 0x06666666;
    lcs.lcsEndpoints.ciexyzBlue.ciexyzX = 0x0999999A;
    lcs.lcsEndpoints.ciexyzBlue.ciexyzY = 0x03D70A3D;
    lcs.lcsEndpoints.ciexyzBlue.ciexyzZ = 0x328F5C29;
    lcs.lcsGammaRed = lcs.lcsGammaGreen = lcs.lcsGammaBlue = 0x00023333;

    BYTE *icc = NULL;
    CHECK(pFromLcs(&lcs, &icc) && icc != NULL, "CreateProfileFromLogColorSpaceW");
    if (!icc) return;
    T_PROFILE pr = { 2 /* PROFILE_MEMBUFFER */, icc, (DWORD)GlobalSize(icc) };
    HANDLE hp = pOpen(&pr, 1 /* PROFILE_READ */, 0, 3 /* OPEN_EXISTING */);
    CHECK(hp != NULL, "OpenColorProfileW");
    if (hp) {
        HANDLE hx = pXform(&lcs, hp, NULL, 0);
        CHECK(hx != NULL, "CreateColorTransformW");
        if (hx) {
            BYTE src[6] = { 10, 128, 250, 200, 50, 20 };
            BYTE dst[8];
            memset(dst, 0xAA, sizeof(dst));
            CHECK(pTrans(hx, src, 2 /* BM_RGBTRIPLETS */, 2, 1, 6, dst, 8 /* BM_xRGBQUADS */, 8, NULL, 0),
                  "TranslateBitmapBits RGBTRIPLETS->xRGBQUADS");
            CHECK(dst[2] > 230 && dst[3] == 0 && dst[4] > 180 && dst[7] == 0,
                  "xRGBQUADS pixels=(%u,%u,%u,%u) (%u,%u,%u,%u)",
                  dst[0], dst[1], dst[2], dst[3], dst[4], dst[5], dst[6], dst[7]);

            memset(dst, 0xAA, sizeof(dst));
            CHECK(pTrans(hx, src, 2 /* BM_RGBTRIPLETS */, 2, 1, 6, dst, 0x10 /* BM_xBGRQUADS */, 8, NULL, 0),
                  "TranslateBitmapBits RGBTRIPLETS->xBGRQUADS");
            CHECK(dst[0] > 230 && dst[3] == 0 && dst[6] > 180 && dst[7] == 0,
                  "xBGRQUADS pixels=(%u,%u,%u,%u) (%u,%u,%u,%u)",
                  dst[0], dst[1], dst[2], dst[3], dst[4], dst[5], dst[6], dst[7]);

            /* Roundtrip back from xRGBQUADS with non-zero padding byte */
            BYTE qsrc[4] = { 0x10, 0x80, 0xFA, 0xFF }, rdst[3] = { 0x55, 0x55, 0x55 };
            CHECK(pTrans(hx, qsrc, 8 /* BM_xRGBQUADS */, 1, 1, 4, rdst, 2 /* BM_RGBTRIPLETS */, 3, NULL, 0),
                  "TranslateBitmapBits xRGBQUADS->RGBTRIPLETS");
            CHECK(rdst[2] > 230, "xRGBQUADS->RGBTRIPLETS R=%u", rdst[2]);
            pDel(hx);
        }
        pCloseFn(hp);
    }
    GlobalFree(icc);
}

/* ---- 2. adsldp!ADSystemInfo + secur32!GetUserNameExW / GetComputerObjectNameW ---- */
static const GUID CLSID_ADSystemInfo_T = { 0x50B6327F, 0xAFD1, 0x11D2, { 0x9C, 0xB9, 0x00, 0x00, 0xF8, 0x7A, 0x36, 0x9E } };
static const GUID IID_IADsADSystemInfo_T = { 0x5BB11929, 0xAFD1, 0x11D2, { 0x9C, 0xB9, 0x00, 0x00, 0xF8, 0x7A, 0x36, 0x9E } };

typedef struct IADsADSystemInfo_T IADsADSystemInfo_T;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IADsADSystemInfo_T *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IADsADSystemInfo_T *);
    ULONG   (WINAPI *Release)(IADsADSystemInfo_T *);
    HRESULT (WINAPI *GetTypeInfoCount)(IADsADSystemInfo_T *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IADsADSystemInfo_T *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(IADsADSystemInfo_T *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IADsADSystemInfo_T *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *get_UserName)(IADsADSystemInfo_T *, BSTR *);
    HRESULT (WINAPI *get_ComputerName)(IADsADSystemInfo_T *, BSTR *);
} IADsADSystemInfo_TVtbl;
struct IADsADSystemInfo_T { const IADsADSystemInfo_TVtbl *lpVtbl; };

static void test_adsysteminfo_and_secur32(void)
{
    HMODULE hSec = LoadLibraryA("secur32.dll");
    CHECK(hSec != NULL, "LoadLibraryA(secur32.dll)");
    if (hSec) {
        typedef BOOLEAN (WINAPI *pGetNameW)(int, WCHAR *, ULONG *);
        pGetNameW pUserW = (pGetNameW)(void *)GetProcAddress(hSec, "GetUserNameExW");
        pGetNameW pCompW = (pGetNameW)(void *)GetProcAddress(hSec, "GetComputerObjectNameW");
        CHECK(pUserW != NULL && pCompW != NULL, "secur32 exports");
        if (pUserW && pCompW) {
            WCHAR buf[256] = {0};
            ULONG sz = 256;
            SetLastError(0);
            CHECK(!pUserW(1 /* NameFullyQualifiedDN */, buf, &sz) && GetLastError() == ERROR_NONE_MAPPED,
                  "GetUserNameExW(DN) err=%lu", (unsigned long)GetLastError());
            sz = 256;
            SetLastError(0);
            CHECK(!pCompW(1 /* NameFullyQualifiedDN */, buf, &sz) && GetLastError() == ERROR_CANT_ACCESS_DOMAIN_INFO,
                  "GetComputerObjectNameW(DN) err=%lu", (unsigned long)GetLastError());

            sz = 0;
            SetLastError(0);
            CHECK(!pUserW(2 /* NameSamCompatible */, NULL, &sz) && GetLastError() == ERROR_MORE_DATA && sz > 2,
                  "GetUserNameExW(Sam) query sz=%lu err=%lu", (unsigned long)sz, (unsigned long)GetLastError());
            CHECK(pUserW(2, buf, &sz) && wcschr(buf, L'\\') != NULL, "GetUserNameExW(Sam) value");

            sz = 0;
            SetLastError(0);
            CHECK(!pCompW(3 /* NameDisplay */, NULL, &sz) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && sz > 1,
                  "GetComputerObjectNameW(Display) query sz=%lu err=%lu", (unsigned long)sz, (unsigned long)GetLastError());
            CHECK(pCompW(3, buf, &sz) && buf[0] != 0, "GetComputerObjectNameW(Display) value");
        }
    }

    CHECK(CoInitializeEx(NULL, COINIT_MULTITHREADED) == S_OK, "CoInitializeEx");
    IADsADSystemInfo_T *si = NULL;
    CHECK(CoCreateInstance(&CLSID_ADSystemInfo_T, NULL, CLSCTX_INPROC_SERVER, &IID_IADsADSystemInfo_T, (void **)&si) == S_OK && si != NULL,
          "CoCreateInstance(ADSystemInfo)");
    if (si) {
        BSTR b = (BSTR)(uintptr_t)0x1234;
        HRESULT hr = si->lpVtbl->get_UserName(si, &b);
        CHECK(hr == HRESULT_FROM_WIN32(ERROR_NONE_MAPPED) && b == NULL,
              "ADSystemInfo::get_UserName hr=0x%08lx b=%p", (unsigned long)hr, (void *)b);
        b = (BSTR)(uintptr_t)0x5678;
        hr = si->lpVtbl->get_ComputerName(si, &b);
        CHECK(hr == HRESULT_FROM_WIN32(ERROR_CANT_ACCESS_DOMAIN_INFO) && b == NULL,
              "ADSystemInfo::get_ComputerName hr=0x%08lx b=%p", (unsigned long)hr, (void *)b);
        si->lpVtbl->Release(si);
    }
    CoUninitialize();
}

/* ---- 3. inetmib1!SnmpExtensionInit (1.3.6.1.2.1.1 len=7) & MIB-II under --unshare-net ---- */
static void test_inetmib1_win11_parity(void)
{
    HMODULE hMib = LoadLibraryA("inetmib1.dll");
    HMODULE hApi = LoadLibraryA("snmpapi.dll");
    CHECK(hMib != NULL && hApi != NULL, "LoadLibrary inetmib1/snmpapi");
    if (!hMib || !hApi) return;

    typedef BOOL  (WINAPI *pInit)(DWORD, HANDLE *, AsnObjectIdentifier *);
    typedef BOOL  (WINAPI *pInitEx)(AsnObjectIdentifier *);
    typedef BOOL  (WINAPI *pQuery)(BYTE, SnmpVarBindList *, AsnInteger32 *, AsnInteger32 *);
    typedef LPSTR (WINAPI *pOidToA)(AsnObjectIdentifier *);
    typedef INT   (WINAPI *pOidCpy)(AsnObjectIdentifier *, AsnObjectIdentifier *);
    typedef VOID  (WINAPI *pVbFree)(SnmpVarBind *);

    pInit fnInit = (pInit)(void *)GetProcAddress(hMib, "SnmpExtensionInit");
    pInitEx fnInitEx = (pInitEx)(void *)GetProcAddress(hMib, "SnmpExtensionInitEx");
    pQuery fnQuery = (pQuery)(void *)GetProcAddress(hMib, "SnmpExtensionQuery");
    pOidToA fnToA = (pOidToA)(void *)GetProcAddress(hApi, "SnmpUtilOidToA");
    pOidCpy fnCpy = (pOidCpy)(void *)GetProcAddress(hApi, "SnmpUtilOidCpy");
    pVbFree fnVbFree = (pVbFree)(void *)GetProcAddress(hApi, "SnmpUtilVarBindFree");
    CHECK(fnInit && fnInitEx && fnQuery && fnToA && fnCpy && fnVbFree, "inetmib1/snmpapi exports");
    if (!fnInit || !fnInitEx || !fnQuery || !fnToA || !fnCpy || !fnVbFree) return;

    HANDLE ev = (HANDLE)(uintptr_t)0x1;
    AsnObjectIdentifier reg = {0, NULL};
    CHECK(fnInit(0, &ev, &reg) == TRUE && reg.idLength == 7 && reg.ids != NULL &&
          strcmp(fnToA(&reg), "1.3.6.1.2.1.1") == 0,
          "SnmpExtensionInit region=%s len=%u", reg.ids ? fnToA(&reg) : "(null)", reg.idLength);

    AsnObjectIdentifier next_reg = { 99, (UINT *)(uintptr_t)0x1 };
    CHECK(fnInitEx(&next_reg) == FALSE && next_reg.idLength == 0 && next_reg.ids == NULL,
          "SnmpExtensionInitEx returns FALSE");

    /* Verify loopback interface, ipAddrTable, and ipRouteTable work under --unshare-net */
    UINT oids[3][10] = {
        { 1, 3, 6, 1, 2, 1, 2, 2, 1, 2 },  /* ifDescr */
        { 1, 3, 6, 1, 2, 1, 4, 20, 1, 1 }, /* ipAdEntAddr */
        { 1, 3, 6, 1, 2, 1, 4, 21, 1, 1 }, /* ipRouteDest */
    };
    BYTE expect_types[3] = { ASN_OCTETSTRING, ASN_IPADDRESS, ASN_IPADDRESS };
    UINT expect_lens[3] = { 11, 14, 14 };
    for (int i = 0; i < 3; i++) {
        SnmpVarBind vb;
        memset(&vb, 0, sizeof(vb));
        AsnObjectIdentifier src = { 10, oids[i] };
        fnCpy(&vb.name, &src);
        SnmpVarBindList vbl = { &vb, 1 };
        AsnInteger32 err = -1, idx = -1;
        CHECK(fnQuery(SNMP_PDU_GETNEXT, &vbl, &err, &idx) && err == SNMP_ERRORSTATUS_NOERROR && idx == 0,
              "GETNEXT[%d] err=%ld idx=%ld", i, (long)err, (long)idx);
        CHECK(vb.name.idLength == expect_lens[i] && vb.value.asnType == expect_types[i],
              "GETNEXT[%d] len=%u type=%#x", i, vb.name.idLength, vb.value.asnType);
        fnVbFree(&vb);
    }
}

/* ---- 4. shell32!SHFileOperationA/W ABI packing + FOF_ALLOWUNDO trash ---- */
static void test_shfileop_layout_and_undo(void)
{
#if defined(__i386__)
    CHECK(offsetof(SHFILEOPSTRUCTA, fAnyOperationsAborted) == 18 && sizeof(SHFILEOPSTRUCTA) == 30,
          "i386 SHFILEOPSTRUCTA off=%u sz=%u",
          (unsigned)offsetof(SHFILEOPSTRUCTA, fAnyOperationsAborted), (unsigned)sizeof(SHFILEOPSTRUCTA));
    CHECK(offsetof(SHFILEOPSTRUCTW, fAnyOperationsAborted) == 18 && sizeof(SHFILEOPSTRUCTW) == 30,
          "i386 SHFILEOPSTRUCTW off=%u sz=%u",
          (unsigned)offsetof(SHFILEOPSTRUCTW, fAnyOperationsAborted), (unsigned)sizeof(SHFILEOPSTRUCTW));
#else
    CHECK(offsetof(SHFILEOPSTRUCTA, fAnyOperationsAborted) == 36 && sizeof(SHFILEOPSTRUCTA) == 56,
          "x64 SHFILEOPSTRUCTA off=%u sz=%u",
          (unsigned)offsetof(SHFILEOPSTRUCTA, fAnyOperationsAborted), (unsigned)sizeof(SHFILEOPSTRUCTA));
    CHECK(offsetof(SHFILEOPSTRUCTW, fAnyOperationsAborted) == 36 && sizeof(SHFILEOPSTRUCTW) == 56,
          "x64 SHFILEOPSTRUCTW off=%u sz=%u",
          (unsigned)offsetof(SHFILEOPSTRUCTW, fAnyOperationsAborted), (unsigned)sizeof(SHFILEOPSTRUCTW));
#endif

    char tmp[MAX_PATH], dir[MAX_PATH], f1[MAX_PATH + 32], f2[MAX_PATH + 32];
    CHECK(GetTempPathA(sizeof(tmp), tmp) > 0, "GetTempPathA");
    snprintf(dir, sizeof(dir), "%striage1440_%lu", tmp, (unsigned long)GetCurrentProcessId());
    CreateDirectoryA(dir, NULL);

    snprintf(f1, sizeof(f1), "%s\\a.txt", dir);
    snprintf(f2, sizeof(f2), "%s\\b.txt", dir);
    HANDLE hf = CreateFileA(f1, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileA(a.txt)");
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD nw = 0;
        WriteFile(hf, "triage1440\n", 11, &nw, NULL);
        CloseHandle(hf);
    }

    char from_zz[MAX_PATH + 64], to_zz[MAX_PATH + 64];
    memset(from_zz, 0, sizeof(from_zz));
    memset(to_zz, 0, sizeof(to_zz));
    strcpy(from_zz, f1);
    strcpy(to_zz, f2);

    SHFILEOPSTRUCTA op;
    memset(&op, 0, sizeof(op));
    op.wFunc = FO_COPY;
    op.pFrom = from_zz;
    op.pTo = to_zz;
    op.fFlags = FOF_NO_UI;
    op.fAnyOperationsAborted = (BOOL)0xdeadbeef;
    CHECK(SHFileOperationA(&op) == 0 && op.fAnyOperationsAborted == FALSE, "SHFileOperationA FO_COPY");
    CHECK(GetFileAttributesA(f2) != INVALID_FILE_ATTRIBUTES, "copied b.txt exists");

    /* FOF_ALLOWUNDO trash verification when XDG_DATA_HOME points to a test trash */
    char xdg[MAX_PATH];
    if (GetEnvironmentVariableA("XDG_DATA_HOME", xdg, sizeof(xdg)) && xdg[0] == '/' && strstr(xdg, "titania-test-trash")) {
        char wt[MAX_PATH], tf[MAX_PATH + 64], ti[MAX_PATH + 64];
        snprintf(wt, sizeof(wt), "Z:%s\\Trash", xdg);
        for (char *c = wt; *c; c++) if (*c == '/') *c = '\\';
        snprintf(tf, sizeof(tf), "%s\\files\\b.txt", wt);
        snprintf(ti, sizeof(ti), "%s\\info\\b.txt.trashinfo", wt);
        DeleteFileA(tf);
        DeleteFileA(ti);

        memset(&op, 0, sizeof(op));
        op.wFunc = FO_DELETE;
        op.pFrom = to_zz;
        op.fFlags = FOF_NO_UI | FOF_ALLOWUNDO;
        op.fAnyOperationsAborted = (BOOL)0xdeadbeef;
        CHECK(SHFileOperationA(&op) == 0 && op.fAnyOperationsAborted == FALSE, "SHFileOperationA FO_DELETE FOF_ALLOWUNDO");
        CHECK(GetFileAttributesA(f2) == INVALID_FILE_ATTRIBUTES, "b.txt removed from source");
        CHECK(GetFileAttributesA(tf) != INVALID_FILE_ATTRIBUTES, "b.txt moved to XDG Trash/files");
        CHECK(GetFileAttributesA(ti) != INVALID_FILE_ATTRIBUTES, "b.txt.trashinfo created in XDG Trash/info");
        DeleteFileA(tf);
        DeleteFileA(ti);
    }

    DeleteFileA(f1);
    DeleteFileA(f2);
    RemoveDirectoryA(dir);
}

int main(void)
{
    test_mscms_xquad_padding();
    test_adsysteminfo_and_secur32();
    test_inetmib1_win11_parity();
    test_shfileop_layout_and_undo();

    if (g_fail) {
        fprintf(stderr, "TEST_P2_UNIT_TRIAGE_1440 FAILED (%d passed, %d failed)\n", g_pass, g_fail);
        return 1;
    }
    printf("TEST_P2_UNIT_TRIAGE_1440 OK (%d passed)\n", g_pass);
    return 0;
}
