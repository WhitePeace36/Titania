/*
 * wave_856.c: Windows 10.0.26100 oracle parity regressions for Pass 25
 * (comdlg32, dcomp, mscms, prntvpt, propsys/mfplat, richedit, shcore, msctf, uiautomationcore).
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

#define VTBL(p) (*(void ***)(p))
#define CALL(p, slot, ret, args) ((ret (WINAPI *) args)(VTBL(p)[slot]))

static void rel(void **pp)
{
    if (pp && *pp) {
        void *p = *pp;
        *pp = NULL;
        CALL(p, 2, ULONG, (void *))(p);
    }
}

static FARPROC gpa(const char *dll, const char *fn)
{
    HMODULE m = LoadLibraryA(dll);
    return m ? GetProcAddress(m, fn) : NULL;
}

/* 1. comdlg32: GetFileTitleW accepts '*' in filename on Win26100 */
static void test_comdlg(void)
{
    typedef short (WINAPI *fn_GetFileTitleW)(LPCWSTR, LPWSTR, WORD);
    fn_GetFileTitleW pGetTitle = (fn_GetFileTitleW)gpa("comdlg32.dll", "GetFileTitleW");
    CHECK(pGetTitle != NULL, "GetFileTitleW missing");
    if (!pGetTitle) return;

    WCHAR buf[64];
    memset(buf, 0, sizeof(buf));
    short r = pGetTitle(L"C:\\dir\\bad*name.qzx", buf, 64);
    CHECK(r == 0 && wcscmp(buf, L"bad*name.qzx") == 0,
          "GetFileTitleW('*') r=%d buf='%ls'", (int)r, buf);
    CHECK(pGetTitle(L"C:\\dir\\", buf, 64) == -1, "GetFileTitleW trailing sep");
    CHECK(pGetTitle(L"C:\\dir\\bad?name.qzx", buf, 64) == -1, "GetFileTitleW '?'");
}

/* 2. dcomp: DCompositionCreateDevice2(NULL, IID_IDCompositionDevice2) -> E_NOINTERFACE */
static void test_dcomp(void)
{
    static const GUID iid_dcomp1   = { 0xc37ea93au, 0xe7aa, 0x450d, {0xb1,0x6f,0x97,0x46,0xcb,0x04,0x07,0xf3} };
    static const GUID iid_dcomp2   = { 0x75f6468du, 0x1b8e, 0x447c, {0x9b,0xc6,0x75,0xfe,0xa8,0x0b,0x5b,0x25} };
    static const GUID iid_desktop  = { 0x5f4633feu, 0x1e08, 0x4cb8, {0x8c,0x75,0xce,0x24,0x33,0x3f,0x56,0x02} };
    typedef HRESULT (WINAPI *fn_DC)(void *, const GUID *, void **);
    fn_DC pDC1 = (fn_DC)gpa("dcomp.dll", "DCompositionCreateDevice");
    fn_DC pDC2 = (fn_DC)gpa("dcomp.dll", "DCompositionCreateDevice2");
    CHECK(pDC1 && pDC2, "dcomp exports missing");
    if (!pDC1 || !pDC2) return;

    void *d1 = NULL, *d2 = (void *)(uintptr_t)0xdead, *dd = NULL;
    HRESULT hr1 = pDC1(NULL, &iid_dcomp1, &d1);
    CHECK(hr1 == S_OK && d1 != NULL, "DCompositionCreateDevice(NULL, v1) hr=0x%08lx", (unsigned long)hr1);
    HRESULT hr2 = pDC2(NULL, &iid_dcomp2, &d2);
    CHECK(hr2 == (HRESULT)0x80004002u && d2 == NULL,
          "DCompositionCreateDevice2(NULL, v2) hr=0x%08lx d2=%p", (unsigned long)hr2, d2);
    HRESULT hr3 = pDC2(NULL, &iid_desktop, &dd);
    CHECK(hr3 == S_OK && dd != NULL,
          "DCompositionCreateDevice2(NULL, desktop) hr=0x%08lx", (unsigned long)hr3);
    rel(&dd);
    rel(&d1);
}

/* 3. mscms: NULL handle -> ERROR_INVALID_PARAMETER, invalid non-NULL -> ERROR_INVALID_HANDLE,
 *    and sRGB transform roundtrip (including ICC v4 para func_type=3). */
typedef struct { DWORD dwType; PVOID pProfileData; DWORD cbDataSize; } T_PROFILE;
typedef union { struct { WORD red, green, blue; } rgb; BYTE raw[8]; struct { DWORD r1; void *r2; } pad; } T_COLOR;

static void wbe32(BYTE *p, uint32_t v) { p[0]=(BYTE)(v>>24); p[1]=(BYTE)(v>>16); p[2]=(BYTE)(v>>8); p[3]=(BYTE)v; }
static void wbe16(BYTE *p, uint16_t v) { p[0]=(BYTE)(v>>8); p[1]=(BYTE)v; }

static int abs_diff_u16(WORD a, WORD b) { return a > b ? (int)(a - b) : (int)(b - a); }

static void test_mscms(void)
{
    typedef BOOL   (WINAPI *fn_GetColorDirW)(LPCWSTR, LPWSTR, PDWORD);
    typedef BOOL   (WINAPI *fn_GetStdCSW)(LPCWSTR, DWORD, LPWSTR, PDWORD);
    typedef HANDLE (WINAPI *fn_OpenProfW)(T_PROFILE *, DWORD, DWORD, DWORD);
    typedef BOOL   (WINAPI *fn_CloseProf)(HANDLE);
    typedef BOOL   (WINAPI *fn_IsValid)(HANDLE, PBOOL);
    typedef BOOL   (WINAPI *fn_GetHdr)(HANDLE, void *);
    typedef BOOL   (WINAPI *fn_GetProfFromH)(HANDLE, BYTE *, DWORD *);
    typedef BOOL   (WINAPI *fn_SetElSz)(HANDLE, DWORD, DWORD);
    typedef HANDLE (WINAPI *fn_WcsCreateIcc)(HANDLE, DWORD);
    typedef HANDLE (WINAPI *fn_CreateXF)(LPLOGCOLORSPACEW, HANDLE, HANDLE, DWORD);
    typedef BOOL   (WINAPI *fn_DelXF)(HANDLE);
    typedef BOOL   (WINAPI *fn_Trans)(HANDLE, T_COLOR *, DWORD, DWORD, T_COLOR *, DWORD);
    typedef BOOL   (WINAPI *fn_CheckC)(HANDLE, T_COLOR *, DWORD, DWORD, BYTE *);
    typedef DWORD  (WINAPI *fn_GetCMM)(HANDLE, DWORD);
    typedef BOOL   (WINAPI *fn_CloseDisp)(HANDLE);

    fn_GetColorDirW pGetDir = (fn_GetColorDirW)gpa("mscms.dll", "GetColorDirectoryW");
    fn_GetStdCSW    pGetStd = (fn_GetStdCSW)gpa("mscms.dll", "GetStandardColorSpaceProfileW");
    fn_OpenProfW    pOpenP  = (fn_OpenProfW)gpa("mscms.dll", "OpenColorProfileW");
    fn_CloseProf    pCloseP = (fn_CloseProf)gpa("mscms.dll", "CloseColorProfile");
    fn_IsValid      pValid  = (fn_IsValid)gpa("mscms.dll", "IsColorProfileValid");
    fn_GetHdr       pGetHdr = (fn_GetHdr)gpa("mscms.dll", "GetColorProfileHeader");
    fn_GetProfFromH pFromH  = (fn_GetProfFromH)gpa("mscms.dll", "GetColorProfileFromHandle");
    fn_SetElSz      pSetSz  = (fn_SetElSz)gpa("mscms.dll", "SetColorProfileElementSize");
    fn_WcsCreateIcc pWcsIcc = (fn_WcsCreateIcc)gpa("mscms.dll", "WcsCreateIccProfile");
    fn_CreateXF     pCreate = (fn_CreateXF)gpa("mscms.dll", "CreateColorTransformW");
    fn_DelXF        pDelXF  = (fn_DelXF)gpa("mscms.dll", "DeleteColorTransform");
    fn_Trans        pTrans  = (fn_Trans)gpa("mscms.dll", "TranslateColors");
    fn_CheckC       pCheckC = (fn_CheckC)gpa("mscms.dll", "CheckColors");
    fn_GetCMM       pGetCMM = (fn_GetCMM)gpa("mscms.dll", "GetCMMInfo");
    fn_CloseDisp    pCloseD = (fn_CloseDisp)gpa("mscms.dll", "CloseDisplay");

    CHECK(pGetDir && pGetStd && pOpenP && pCloseP && pValid && pGetHdr && pFromH &&
          pSetSz && pWcsIcc && pCreate && pDelXF && pTrans && pCheckC && pGetCMM && pCloseD,
          "mscms exports missing");
    if (!pOpenP || !pCloseP || !pCreate || !pDelXF || !pTrans) return;

    HANDLE bogus = (HANDLE)(uintptr_t)0x123456;
    BOOL bv = FALSE;
    BYTE hdr[128];
    DWORD sz = sizeof(hdr);
    T_COLOR c1 = { .rgb = { 0, 0, 0 } }, c2 = { .rgb = { 0, 0, 0 } };
    BYTE res = 0;

    SetLastError(0);
    CHECK(!pCloseP(NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "CloseColorProfile(NULL) gle=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(!pCloseP(bogus) && GetLastError() == ERROR_INVALID_HANDLE, "CloseColorProfile(bogus) gle=%lu", (unsigned long)GetLastError());

    SetLastError(0);
    CHECK(!pDelXF(NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "DeleteColorTransform(NULL) gle=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(!pDelXF(bogus) && GetLastError() == ERROR_INVALID_HANDLE, "DeleteColorTransform(bogus) gle=%lu", (unsigned long)GetLastError());

    SetLastError(0);
    CHECK(!pTrans(NULL, &c1, 1, 2, &c2, 2) && GetLastError() == ERROR_INVALID_PARAMETER, "TranslateColors(NULL) gle=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(!pTrans(bogus, &c1, 1, 2, &c2, 2) && GetLastError() == ERROR_INVALID_HANDLE, "TranslateColors(bogus) gle=%lu", (unsigned long)GetLastError());

    SetLastError(0);
    CHECK(!pValid(NULL, &bv) && GetLastError() == ERROR_INVALID_PARAMETER, "IsColorProfileValid(NULL) gle=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(!pValid(bogus, &bv) && GetLastError() == ERROR_INVALID_HANDLE, "IsColorProfileValid(bogus) gle=%lu", (unsigned long)GetLastError());

    SetLastError(0);
    CHECK(!pGetHdr(NULL, hdr) && GetLastError() == ERROR_INVALID_PARAMETER, "GetColorProfileHeader(NULL) gle=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(!pGetHdr(bogus, hdr) && GetLastError() == ERROR_INVALID_HANDLE, "GetColorProfileHeader(bogus) gle=%lu", (unsigned long)GetLastError());

    SetLastError(0);
    CHECK(!pFromH(NULL, hdr, &sz) && GetLastError() == ERROR_INVALID_PARAMETER, "GetColorProfileFromHandle(NULL) gle=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(!pFromH(bogus, hdr, &sz) && GetLastError() == ERROR_INVALID_HANDLE, "GetColorProfileFromHandle(bogus) gle=%lu", (unsigned long)GetLastError());

    SetLastError(0);
    CHECK(!pSetSz(NULL, 0x74657374u, 4) && GetLastError() == ERROR_INVALID_PARAMETER, "SetColorProfileElementSize(NULL) gle=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(!pSetSz(bogus, 0x74657374u, 4) && GetLastError() == ERROR_INVALID_HANDLE, "SetColorProfileElementSize(bogus) gle=%lu", (unsigned long)GetLastError());

    SetLastError(0);
    CHECK(!pWcsIcc(NULL, 0) && GetLastError() == ERROR_INVALID_PARAMETER, "WcsCreateIccProfile(NULL) gle=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(!pWcsIcc(bogus, 0) && GetLastError() == ERROR_INVALID_HANDLE, "WcsCreateIccProfile(bogus) gle=%lu", (unsigned long)GetLastError());

    SetLastError(0);
    CHECK(!pCheckC(NULL, &c1, 1, 2, &res) && GetLastError() == ERROR_INVALID_PARAMETER, "CheckColors(NULL) gle=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(!pCheckC(bogus, &c1, 1, 2, &res) && GetLastError() == ERROR_INVALID_HANDLE, "CheckColors(bogus) gle=%lu", (unsigned long)GetLastError());

    SetLastError(0);
    CHECK(pGetCMM(NULL, 1) == 0 && GetLastError() == ERROR_INVALID_PARAMETER, "GetCMMInfo(NULL) gle=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(pGetCMM(bogus, 1) == 0 && GetLastError() == ERROR_INVALID_HANDLE, "GetCMMInfo(bogus) gle=%lu", (unsigned long)GetLastError());

    SetLastError(0);
    CHECK(!pCloseD(NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "CloseDisplay(NULL) gle=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(!pCloseD(bogus) && GetLastError() == ERROR_INVALID_HANDLE, "CloseDisplay(bogus) gle=%lu", (unsigned long)GetLastError());

    /* sRGB system profile roundtrip */
    WCHAR dir[MAX_PATH] = {0}, name[MAX_PATH] = {0}, full[MAX_PATH * 2] = {0};
    DWORD dsz = sizeof(dir), nsz = sizeof(name);
    if (pGetDir(NULL, dir, &dsz) && pGetStd(NULL, 0x73524742u, name, &nsz)) {
        if (wcschr(name, L'\\') || wcschr(name, L':'))
            wcsncpy(full, name, MAX_PATH * 2 - 1);
        else
            swprintf(full, MAX_PATH * 2, L"%ls\\%ls", dir, name);
        T_PROFILE pr = { 1 /* PROFILE_FILENAME */, full, (DWORD)((wcslen(full) + 1) * sizeof(WCHAR)) };
        HANDLE hp = pOpenP(&pr, 1, FILE_SHARE_READ, OPEN_EXISTING);
        CHECK(hp != NULL, "OpenColorProfileW(sRGB)");
        if (hp) {
            LOGCOLORSPACEW lcs;
            memset(&lcs, 0, sizeof(lcs));
            lcs.lcsSignature = 0x50534F43u;
            lcs.lcsVersion = 0x400;
            lcs.lcsSize = sizeof(lcs);
            lcs.lcsCSType = 0x73524742u;
            lcs.lcsIntent = LCS_GM_IMAGES;
            HANDLE hx = pCreate(&lcs, hp, NULL, 2);
            CHECK(hx != NULL, "CreateColorTransformW(sRGB)");
            if (hx) {
                T_COLOR in_c[3], out_c[3];
                memset(in_c, 0, sizeof(in_c)); memset(out_c, 0, sizeof(out_c));
                in_c[0].rgb.red = 0;     in_c[0].rgb.green = 0;     in_c[0].rgb.blue = 0;
                in_c[1].rgb.red = 65535; in_c[1].rgb.green = 0;     in_c[1].rgb.blue = 0;
                in_c[2].rgb.red = 32768; in_c[2].rgb.green = 32768; in_c[2].rgb.blue = 32768;
                CHECK(pTrans(hx, in_c, 3, 2, out_c, 2), "TranslateColors(sRGB)");
                CHECK(abs_diff_u16(out_c[0].rgb.red, 0) < 1024 &&
                      abs_diff_u16(out_c[1].rgb.red, 65535) < 1024 &&
                      abs_diff_u16(out_c[1].rgb.green, 0) < 1024 &&
                      abs_diff_u16(out_c[2].rgb.red, 32768) < 1024 &&
                      abs_diff_u16(out_c[2].rgb.green, 32768) < 1024 &&
                      abs_diff_u16(out_c[2].rgb.blue, 32768) < 1024,
                      "sRGB roundtrip mismatch: mid=(%u,%u,%u)",
                      out_c[2].rgb.red, out_c[2].rgb.green, out_c[2].rgb.blue);
                pDelXF(hx);
            }
            pCloseP(hp);
        }
    }

    /* Synthetic ICC v4 profile with para func_type=3 sRGB TRC */
    {
        BYTE icc[128 + 4 + 6 * 12 + 3 * 20 + 32];
        memset(icc, 0, sizeof(icc));
        wbe32(icc + 0, (uint32_t)sizeof(icc));
        wbe32(icc + 8, 0x04200000u);
        memcpy(icc + 12, "mntrRGB XYZ ", 12);
        memcpy(icc + 36, "acsp", 4);
        wbe32(icc + 128, 6);
        DWORD off_rxyz = 128 + 4 + 6 * 12;
        DWORD off_gxyz = off_rxyz + 20;
        DWORD off_bxyz = off_gxyz + 20;
        DWORD off_para = off_bxyz + 20;
        struct { const char *sig; DWORD off, sz; } ents[6] = {
            { "rXYZ", off_rxyz, 20 }, { "gXYZ", off_gxyz, 20 }, { "bXYZ", off_bxyz, 20 },
            { "rTRC", off_para, 32 }, { "gTRC", off_para, 32 }, { "bTRC", off_para, 32 },
        };
        for (int i = 0; i < 6; i++) {
            BYTE *e = icc + 132 + i * 12;
            memcpy(e, ents[i].sig, 4);
            wbe32(e + 4, ents[i].off);
            wbe32(e + 8, ents[i].sz);
        }
        memcpy(icc + off_rxyz, "XYZ ", 4); wbe32(icc + off_rxyz + 8, 0x6fa2); wbe32(icc + off_rxyz + 12, 0x38f5); wbe32(icc + off_rxyz + 16, 0x0390);
        memcpy(icc + off_gxyz, "XYZ ", 4); wbe32(icc + off_gxyz + 8, 0x6299); wbe32(icc + off_gxyz + 12, 0xb785); wbe32(icc + off_gxyz + 16, 0x18da);
        memcpy(icc + off_bxyz, "XYZ ", 4); wbe32(icc + off_bxyz + 8, 0x24a0); wbe32(icc + off_bxyz + 12, 0x0f84); wbe32(icc + off_bxyz + 16, 0xb6cf);
        memcpy(icc + off_para, "para", 4);
        wbe16(icc + off_para + 8, 3);
        wbe32(icc + off_para + 12, 0x00026666u); /* g=2.4 */
        wbe32(icc + off_para + 16, 0x0000f2a7u); /* a=1/1.055 */
        wbe32(icc + off_para + 20, 0x00000d59u); /* b=0.055/1.055 */
        wbe32(icc + off_para + 24, 0x000013d0u); /* c=1/12.92 */
        wbe32(icc + off_para + 28, 0x00000a5bu); /* d=0.04045 */

        T_PROFILE pr = { 2 /* PROFILE_MEMBUFFER */, icc, (DWORD)sizeof(icc) };
        HANDLE hp = pOpenP(&pr, 1, 0, 0);
        CHECK(hp != NULL, "OpenColorProfileW(para mem)");
        if (hp) {
            LOGCOLORSPACEW lcs;
            memset(&lcs, 0, sizeof(lcs));
            lcs.lcsSignature = 0x50534F43u; lcs.lcsVersion = 0x400; lcs.lcsSize = sizeof(lcs);
            lcs.lcsCSType = 0x73524742u; lcs.lcsIntent = LCS_GM_IMAGES;
            HANDLE hx = pCreate(&lcs, hp, NULL, 2);
            CHECK(hx != NULL, "CreateColorTransformW(para)");
            if (hx) {
                T_COLOR in_c = { .rgb = { 32768, 32768, 32768 } }, out_c = { .rgb = { 0, 0, 0 } };
                CHECK(pTrans(hx, &in_c, 1, 2, &out_c, 2), "TranslateColors(para)");
                CHECK(abs_diff_u16(out_c.rgb.red, 32768) < 256 &&
                      abs_diff_u16(out_c.rgb.green, 32768) < 256 &&
                      abs_diff_u16(out_c.rgb.blue, 32768) < 256,
                      "para func_type=3 mid=(%u,%u,%u)", out_c.rgb.red, out_c.rgb.green, out_c.rgb.blue);
                pDelXF(hx);
            }
            pCloseP(hp);
        }
    }
}

/* 4. prntvpt: PTReleaseMemory(NULL) -> E_INVALIDARG */
static void test_prntvpt(void)
{
    typedef HRESULT (WINAPI *fn_PTRelease)(void *);
    fn_PTRelease pRel = (fn_PTRelease)gpa("prntvpt.dll", "PTReleaseMemory");
    CHECK(pRel != NULL, "PTReleaseMemory missing");
    if (!pRel) return;
    HRESULT hr = pRel(NULL);
    CHECK(hr == E_INVALIDARG, "PTReleaseMemory(NULL) hr=0x%08lx", (unsigned long)hr);
}

/* 5. propsys: PropVariantTo* numeric unparseable string -> TYPE_E_TYPEMISMATCH (0x80028ca0) */
typedef struct {
    WORD vt, r1, r2, r3;
    union { SHORT iVal; LONG lVal; ULONG ulVal; LONGLONG hVal; double dblVal; WCHAR *pwszVal; void *pad[2]; } u;
} T_PV;

static void test_propsys(void)
{
    typedef HRESULT (WINAPI *fn_I16)(const T_PV *, SHORT *);
    typedef HRESULT (WINAPI *fn_U16)(const T_PV *, USHORT *);
    typedef HRESULT (WINAPI *fn_I32)(const T_PV *, LONG *);
    typedef HRESULT (WINAPI *fn_U32)(const T_PV *, ULONG *);
    typedef HRESULT (WINAPI *fn_I64)(const T_PV *, LONGLONG *);
    typedef HRESULT (WINAPI *fn_U64)(const T_PV *, ULONGLONG *);
    typedef HRESULT (WINAPI *fn_Dbl)(const T_PV *, double *);
    typedef HRESULT (WINAPI *fn_Bool)(const T_PV *, BOOL *);

    fn_I16  pI16  = (fn_I16)gpa("propsys.dll", "PropVariantToInt16");
    fn_U16  pU16  = (fn_U16)gpa("propsys.dll", "PropVariantToUInt16");
    fn_I32  pI32  = (fn_I32)gpa("propsys.dll", "PropVariantToInt32");
    fn_U32  pU32  = (fn_U32)gpa("propsys.dll", "PropVariantToUInt32");
    fn_I64  pI64  = (fn_I64)gpa("propsys.dll", "PropVariantToInt64");
    fn_U64  pU64  = (fn_U64)gpa("propsys.dll", "PropVariantToUInt64");
    fn_Dbl  pDbl  = (fn_Dbl)gpa("propsys.dll", "PropVariantToDouble");
    fn_Bool pBool = (fn_Bool)gpa("propsys.dll", "PropVariantToBoolean");
    CHECK(pI16 && pU16 && pI32 && pU32 && pI64 && pU64 && pDbl && pBool, "propsys exports missing");
    if (!pI32) return;

    WCHAR bad[] = L"notanumber";
    T_PV pv;
    memset(&pv, 0, sizeof(pv));
    pv.vt = 31; /* VT_LPWSTR */
    pv.u.pwszVal = bad;

    const HRESULT HR_TYPE_MISMATCH = (HRESULT)0x80028ca0u;
    const HRESULT HR_DISP_MISMATCH = (HRESULT)0x80020005u;
    SHORT i16 = 7; USHORT u16 = 7; LONG i32 = 99; ULONG u32 = 99; LONGLONG i64 = 99; ULONGLONG u64 = 99; double d = 9.0; BOOL b = TRUE;
    CHECK(pI16(&pv, &i16) == HR_TYPE_MISMATCH && i16 == 0, "PropVariantToInt16(bad str)");
    CHECK(pU16(&pv, &u16) == HR_TYPE_MISMATCH && u16 == 0, "PropVariantToUInt16(bad str)");
    CHECK(pI32(&pv, &i32) == HR_TYPE_MISMATCH && i32 == 0, "PropVariantToInt32(bad str)");
    CHECK(pU32(&pv, &u32) == HR_TYPE_MISMATCH && u32 == 0, "PropVariantToUInt32(bad str)");
    CHECK(pI64(&pv, &i64) == HR_TYPE_MISMATCH && i64 == 0, "PropVariantToInt64(bad str)");
    CHECK(pU64(&pv, &u64) == HR_TYPE_MISMATCH && u64 == 0, "PropVariantToUInt64(bad str)");
    CHECK(pDbl(&pv, &d)   == HR_TYPE_MISMATCH && d == 0.0, "PropVariantToDouble(bad str)");
    CHECK(pBool(&pv, &b)  == HR_DISP_MISMATCH && b == FALSE, "PropVariantToBoolean(bad str)");
}

/* 6. richedit: EM_GETTEXTLENGTHEX with GTL_PRECISE without GTL_NUMCHARS returns bytes */
#pragma pack(push, 4)
typedef struct { DWORD flags; UINT codepage; } T_STEX;
typedef struct { DWORD flags; UINT codepage; } T_GTLEX;
#pragma pack(pop)

static void test_richedit(void)
{
    LoadLibraryA("msftedit.dll");
    HWND host = CreateWindowExW(0, L"STATIC", L"w856re", WS_POPUP, 0, 0, 200, 100, NULL, NULL, GetModuleHandleW(NULL), NULL);
    HWND hw = CreateWindowExW(0, L"RICHEDIT50W", L"", WS_CHILD | ES_MULTILINE | ES_WANTRETURN,
                              0, 0, 180, 80, host, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(hw != NULL, "create RICHEDIT50W");
    if (hw) {
        T_STEX st = { 0, 1200 };
        SendMessageW(hw, WM_USER + 97 /* EM_SETTEXTEX */, (WPARAM)&st, (LPARAM)L"Hello\r\nWorld");
        T_GTLEX g0 = { 0 /* GTL_DEFAULT */, 1200 };
        T_GTLEX g1 = { 1 | 2 /* GTL_USECRLF | GTL_PRECISE */, 1200 };
        T_GTLEX g2 = { 16 | 2 /* GTL_NUMBYTES | GTL_PRECISE */, 1200 };
        T_GTLEX g3 = { 8 | 1 | 2 /* GTL_NUMCHARS | GTL_USECRLF | GTL_PRECISE */, 1200 };
        T_GTLEX g4 = { 2 /* GTL_PRECISE */, 1200 };
        LRESULT r0 = SendMessageW(hw, WM_USER + 95, (WPARAM)&g0, 0);
        LRESULT r1 = SendMessageW(hw, WM_USER + 95, (WPARAM)&g1, 0);
        LRESULT r2 = SendMessageW(hw, WM_USER + 95, (WPARAM)&g2, 0);
        LRESULT r3 = SendMessageW(hw, WM_USER + 95, (WPARAM)&g3, 0);
        LRESULT r4 = SendMessageW(hw, WM_USER + 95, (WPARAM)&g4, 0);
        CHECK(r0 == 11, "GTL_DEFAULT got %ld expected 11", (long)r0);
        CHECK(r1 == 24, "GTL_USECRLF|GTL_PRECISE got %ld expected 24", (long)r1);
        CHECK(r2 == 22, "GTL_NUMBYTES|GTL_PRECISE got %ld expected 22", (long)r2);
        CHECK(r3 == 12, "GTL_NUMCHARS|GTL_USECRLF|GTL_PRECISE got %ld expected 12", (long)r3);
        CHECK(r4 == 22, "GTL_PRECISE got %ld expected 22", (long)r4);
        DestroyWindow(hw);
    }
    if (host) DestroyWindow(host);
}

/* 7. shcore: GetDpiForMonitor(invalid) -> E_HANDLE (0x80070006) */
static void test_shcore_dpi(void)
{
    typedef HRESULT (WINAPI *fn_GetDpi)(HMONITOR, int, UINT *, UINT *);
    fn_GetDpi pGetDpi = (fn_GetDpi)gpa("shcore.dll", "GetDpiForMonitor");
    CHECK(pGetDpi != NULL, "GetDpiForMonitor missing");
    if (!pGetDpi) return;
    UINT dx = 7, dy = 9;
    HRESULT hr = pGetDpi((HMONITOR)(uintptr_t)0xdead, 0, &dx, &dy);
    CHECK(hr == (HRESULT)0x80070006u && dx == 7 && dy == 9,
          "GetDpiForMonitor(invalid) hr=0x%08lx dx=%u dy=%u", (unsigned long)hr, dx, dy);
}

/* 8. msctf: GetGUID(0) -> E_FAIL, CreateDocumentMgr(NULL) -> E_POINTER, GetFocus unfocused -> S_FALSE */
static void test_msctf(void)
{
    typedef HRESULT (WINAPI *fn_Out)(void **);
    fn_Out pCreateTM  = (fn_Out)gpa("msctf.dll", "TF_CreateThreadMgr");
    fn_Out pCreateCat = (fn_Out)gpa("msctf.dll", "TF_CreateCategoryMgr");
    CHECK(pCreateTM && pCreateCat, "msctf exports missing");
    if (!pCreateTM || !pCreateCat) return;

    void *tm = NULL;
    CHECK(pCreateTM(&tm) == S_OK && tm != NULL, "TF_CreateThreadMgr");
    if (tm) {
        HRESULT hr_null = CALL(tm, 5, HRESULT, (void *, void **))(tm, NULL);
        CHECK(hr_null == E_POINTER, "CreateDocumentMgr(NULL) hr=0x%08lx", (unsigned long)hr_null);

        void *foc = (void *)(uintptr_t)0xdead;
        HRESULT hr_foc = CALL(tm, 7, HRESULT, (void *, void **))(tm, &foc);
        CHECK(hr_foc == S_FALSE && foc == NULL,
              "GetFocus(unfocused) hr=0x%08lx foc=%p", (unsigned long)hr_foc, foc);
        rel(&tm);
    }

    void *cat = NULL;
    CHECK(pCreateCat(&cat) == S_OK && cat != NULL, "TF_CreateCategoryMgr");
    if (cat) {
        GUID g, z;
        memset(&g, 0xAA, sizeof(g));
        memset(&z, 0, sizeof(z));
        HRESULT hr = CALL(cat, 15, HRESULT, (void *, DWORD, GUID *))(cat, 0, &g);
        CHECK(hr == E_FAIL && memcmp(&g, &z, sizeof(GUID)) == 0,
              "ITfCategoryMgr::GetGUID(0) hr=0x%08lx", (unsigned long)hr);
        rel(&cat);
    }
}

/* 9. uiautomationcore: CompareElements(NULL) -> E_POINTER, ElementFromHandle(NULL) -> UIA_E_ELEMENTNOTAVAILABLE */
static void test_uia(void)
{
    static const GUID clsid_uia = { 0xff48dba4u, 0x60ef, 0x4201, {0xaa,0x87,0x54,0x10,0x3e,0xef,0x59,0x4e} };
    static const GUID iid_uia   = { 0x30cbe57du, 0xd9d0, 0x452a, {0xab,0x13,0x7a,0xc5,0xac,0x48,0x25,0xee} };
    typedef HRESULT (WINAPI *fn_CoInit)(void *, DWORD);
    typedef void    (WINAPI *fn_CoUninit)(void);
    typedef HRESULT (WINAPI *fn_CoCreate)(const GUID *, void *, DWORD, const GUID *, void **);
    fn_CoInit   pInit   = (fn_CoInit)gpa("ole32.dll", "CoInitializeEx");
    fn_CoUninit pUninit = (fn_CoUninit)gpa("ole32.dll", "CoUninitialize");
    fn_CoCreate pCreate = (fn_CoCreate)gpa("ole32.dll", "CoCreateInstance");
    CHECK(pInit && pUninit && pCreate, "ole32 exports missing");
    if (!pInit || !pUninit || !pCreate) return;

    pInit(NULL, 2 /* COINIT_APARTMENTTHREADED */);
    HWND hw = CreateWindowExW(0, L"STATIC", L"w856uia", WS_POPUP, 0, 0, 64, 64, NULL, NULL, GetModuleHandleW(NULL), NULL);
    void *uia = NULL, *el = NULL;
    HRESULT hr = pCreate(&clsid_uia, NULL, 1 /* CLSCTX_INPROC_SERVER */, &iid_uia, &uia);
    CHECK(hr == S_OK && uia != NULL, "CoCreateInstance(CUIAutomation) hr=0x%08lx", (unsigned long)hr);
    if (uia) {
        CHECK(CALL(uia, 6, HRESULT, (void *, HWND, void **))(uia, hw, &el) == S_OK && el != NULL, "ElementFromHandle(hw)");

        void *tmp = (void *)(uintptr_t)0xdead;
        HRESULT hr_null = CALL(uia, 6, HRESULT, (void *, HWND, void **))(uia, NULL, &tmp);
        CHECK(hr_null == (HRESULT)0x80040201u && tmp == NULL,
              "ElementFromHandle(NULL) hr=0x%08lx tmp=%p", (unsigned long)hr_null, tmp);

        HRESULT hr_nout = CALL(uia, 6, HRESULT, (void *, HWND, void **))(uia, hw, NULL);
        CHECK(hr_nout == E_POINTER, "ElementFromHandle(hw, NULL) hr=0x%08lx", (unsigned long)hr_nout);

        BOOL same = TRUE;
        HRESULT hr_c1 = CALL(uia, 3, HRESULT, (void *, void *, void *, BOOL *))(uia, NULL, el, &same);
        CHECK(hr_c1 == E_POINTER && same == FALSE, "CompareElements(NULL, el) hr=0x%08lx", (unsigned long)hr_c1);
        same = TRUE;
        HRESULT hr_c2 = CALL(uia, 3, HRESULT, (void *, void *, void *, BOOL *))(uia, el, NULL, &same);
        CHECK(hr_c2 == E_POINTER && same == FALSE, "CompareElements(el, NULL) hr=0x%08lx", (unsigned long)hr_c2);
        rel(&el);
        rel(&uia);
    }
    if (hw) DestroyWindow(hw);
    pUninit();
}

int main(void)
{
    test_comdlg();
    test_dcomp();
    test_mscms();
    test_prntvpt();
    test_propsys();
    test_richedit();
    test_shcore_dpi();
    test_msctf();
    test_uia();
    if (g_fail) {
        fprintf(stderr, "WAVE_856 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("WAVE_856 OK\n");
    return 0;
}
