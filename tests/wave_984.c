/*
 * Wave 984: Sweep Pack 24 Win11 10.0.26100 behavioral parity regressions
 * (PDH, WevtApi, RestartManager, WER, UserEnv, SLC, SetupAPI, MSCMS, RPC,
 *  MPR, Normaliz/IDN, Bluetooth, D3DCompiler).
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fails;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

static void *gpa(const WCHAR *dll, const char *fn)
{
    HMODULE m = GetModuleHandleW(dll);
    if (!m) m = LoadLibraryW(dll);
    return m ? (void *)(uintptr_t)GetProcAddress(m, fn) : NULL;
}

static const DWORD SENTINEL = 0x55AA1234u;

static void test_pdh(void)
{
    typedef LONG (WINAPI *fn_OpenQ)(LPCWSTR, DWORD_PTR, HANDLE *);
    typedef LONG (WINAPI *fn_CloseQ)(HANDLE);
    typedef LONG (WINAPI *fn_Parse)(LPCWSTR, void *, LPDWORD, DWORD);
    typedef LONG (WINAPI *fn_AddEng)(HANDLE, LPCWSTR, DWORD_PTR, HANDLE *);
    typedef LONG (WINAPI *fn_GetInfo)(HANDLE, BOOLEAN, LPDWORD, void *);

    fn_OpenQ pOpen = (fn_OpenQ)gpa(L"pdh.dll", "PdhOpenQueryW");
    fn_CloseQ pClose = (fn_CloseQ)gpa(L"pdh.dll", "PdhCloseQuery");
    fn_Parse pParse = (fn_Parse)gpa(L"pdh.dll", "PdhParseCounterPathW");
    fn_AddEng pAdd = (fn_AddEng)gpa(L"pdh.dll", "PdhAddEnglishCounterW");
    fn_GetInfo pInfo = (fn_GetInfo)gpa(L"pdh.dll", "PdhGetCounterInfoW");
    CHECK(pOpen && pClose && pParse && pAdd && pInfo, "pdh exports");
    if (!pOpen || !pClose || !pParse || !pAdd || !pInfo) return;

    BYTE buf[256];
    DWORD sz = 8;
    CHECK((DWORD)pParse(L"\\Memory\\Available Bytes", buf, &sz, 0) == 0xC0000BBDu, "parse short8");
    sz = sizeof(buf);
    CHECK((DWORD)pParse(L"not_a_counter_path", buf, &sz, 0) == 0xC0000BC4u, "parse invalid");
    sz = 0;
    CHECK((DWORD)pParse(L"\\Memory\\Available Bytes", NULL, &sz, 0) == 0x800007D2u && sz > 0, "parse sizeq");

    HANDLE hq = NULL, hc = NULL;
    CHECK(pOpen(NULL, 0, &hq) == 0 && hq != NULL, "pdh open");
    CHECK((DWORD)pAdd(hq, L"\\NoSuchObj984\\NoSuchCnt", 0, &hc) == 0xC0000BB8u, "addeng bogus obj");
    CHECK((DWORD)pAdd(hq, L"\\System\\NoSuchCnt984", 0, &hc) == 0xC0000BB9u, "addeng bogus cnt");
    DWORD isz = 4;
    CHECK((DWORD)pInfo(NULL, FALSE, &isz, NULL) == 0xC0000BBDu, "info null h");
    CHECK((DWORD)pInfo((HANDLE)(uintptr_t)0xDEADu, FALSE, &isz, NULL) == 0xC0000BBCu, "info bad h");
    pClose(hq);
}

static void test_wevt(void)
{
    typedef HANDLE (WINAPI *fn_OpenPub)(HANDLE, DWORD);
    typedef BOOL (WINAPI *fn_NextPub)(HANDLE, DWORD, LPWSTR, PDWORD);
    typedef HANDLE (WINAPI *fn_OpenCfg)(HANDLE, LPCWSTR, DWORD);
    typedef BOOL (WINAPI *fn_GetProp)(HANDLE, DWORD, DWORD, DWORD, void *, PDWORD);
    typedef BOOL (WINAPI *fn_Close)(HANDLE);

    fn_OpenPub pOpenPub = (fn_OpenPub)gpa(L"wevtapi.dll", "EvtOpenPublisherEnum");
    fn_NextPub pNextPub = (fn_NextPub)gpa(L"wevtapi.dll", "EvtNextPublisherId");
    fn_OpenCfg pOpenCfg = (fn_OpenCfg)gpa(L"wevtapi.dll", "EvtOpenChannelConfig");
    fn_GetProp pGetProp = (fn_GetProp)gpa(L"wevtapi.dll", "EvtGetChannelConfigProperty");
    fn_Close pClose = (fn_Close)gpa(L"wevtapi.dll", "EvtClose");
    CHECK(pOpenPub && pNextPub && pOpenCfg && pGetProp && pClose, "wevt exports");
    if (!pOpenPub || !pNextPub || !pOpenCfg || !pGetProp || !pClose) return;

    SetLastError(SENTINEL);
    HANDLE hp = pOpenPub(NULL, 0);
    CHECK(hp != NULL && GetLastError() == 0, "EvtOpenPublisherEnum gle=0");
    if (hp) {
        WCHAR buf[256]; DWORD used = 0;
        SetLastError(SENTINEL);
        BOOL ok = pNextPub(hp, 256, buf, &used);
        CHECK(ok && used > 1 && GetLastError() == 0, "EvtNextPublisherId gle=0");
        pClose(hp);
    }

    SetLastError(SENTINEL);
    HANDLE hc = pOpenCfg(NULL, L"Application", 0);
    CHECK(hc != NULL && GetLastError() == 0, "EvtOpenChannelConfig gle=0");
    if (hc) {
        BYTE var[16] = { 0 }; DWORD used = 0;
        SetLastError(SENTINEL);
        BOOL ok = pGetProp(hc, 0, 0, sizeof(var), var, &used);
        CHECK(ok && GetLastError() == 0, "EvtGetChannelConfigProperty gle=0");
        pClose(hc);
    }
}

static void test_rm_wer_uenv_slc(void)
{
    typedef DWORD (WINAPI *fn_RmStart)(DWORD *, DWORD, WCHAR *);
    typedef DWORD (WINAPI *fn_RmEnd)(DWORD);
    fn_RmStart pRmStart = (fn_RmStart)gpa(L"rstrtmgr.dll", "RmStartSession");
    fn_RmEnd pRmEnd = (fn_RmEnd)gpa(L"rstrtmgr.dll", "RmEndSession");
    CHECK(pRmStart && pRmEnd, "rm exports");
    if (pRmStart && pRmEnd) {
        DWORD s = 0; WCHAR key[64] = { 0 };
        CHECK(pRmStart(&s, 1, key) == 0 && key[0] != 0, "RmStartSession ignores flags");
        if (s) pRmEnd(s);
    }

    typedef HRESULT (WINAPI *fn_WerUnreg)(PVOID);
    typedef HRESULT (WINAPI *fn_WerGetF)(HANDLE, PDWORD);
    typedef HRESULT (WINAPI *fn_WerRegMod)(PCWSTR, PVOID);
    typedef HRESULT (WINAPI *fn_WerUnregMod)(PCWSTR, PVOID);
    fn_WerUnreg pUnreg = (fn_WerUnreg)gpa(L"kernel32.dll", "WerUnregisterMemoryBlock");
    fn_WerGetF pGetF = (fn_WerGetF)gpa(L"kernel32.dll", "WerGetFlags");
    fn_WerRegMod pRegM = (fn_WerRegMod)gpa(L"kernel32.dll", "WerRegisterRuntimeExceptionModule");
    fn_WerUnregMod pUnregM = (fn_WerUnregMod)gpa(L"kernel32.dll", "WerUnregisterRuntimeExceptionModule");
    CHECK(pUnreg && pGetF && pRegM && pUnregM, "wer exports");
    if (pUnreg && pGetF && pRegM && pUnregM) {
        CHECK(pUnreg(NULL) == E_INVALIDARG, "WerUnregisterMemoryBlock(NULL)");
        DWORD fl = 0;
        HRESULT exp_bad = (sizeof(void *) == 8) ? (HRESULT)0x80070006u : (HRESULT)0xD0000008u;
        CHECK(pGetF((HANDLE)(uintptr_t)0xDEADu, &fl) == exp_bad, "WerGetFlags bad proc");
        CHECK(pRegM(L"", NULL) == S_OK, "WerRegisterRuntimeExceptionModule empty");
        pUnregM(L"", NULL);
    }

    typedef BOOL (WINAPI *fn_OpenPT)(HANDLE, DWORD, PHANDLE);
    typedef BOOL (WINAPI *fn_GetUsrDir)(HANDLE, LPWSTR, LPDWORD);
    fn_OpenPT pOpenPT = (fn_OpenPT)gpa(L"advapi32.dll", "OpenProcessToken");
    fn_GetUsrDir pUsrDir = (fn_GetUsrDir)gpa(L"userenv.dll", "GetUserProfileDirectoryW");
    if (pOpenPT && pUsrDir) {
        HANDLE tok = NULL;
        if (pOpenPT(GetCurrentProcess(), TOKEN_QUERY, &tok) && tok) {
            WCHAR dir[MAX_PATH]; DWORD cch = MAX_PATH;
            SetLastError(SENTINEL);
            BOOL ok = pUsrDir(tok, dir, &cch);
            CHECK(ok && cch > 0 && GetLastError() == 0, "GetUserProfileDirectoryW gle=0");
            CloseHandle(tok);
        }
    }

    typedef HRESULT (WINAPI *fn_SLGetDW)(PCWSTR, DWORD *);
    fn_SLGetDW pSL = (fn_SLGetDW)gpa(L"slc.dll", "SLGetWindowsInformationDWORD");
    CHECK(pSL != NULL, "slc export");
    if (pSL) {
        DWORD v = 0;
        CHECK(pSL(L"", &v) == (HRESULT)0xD000000Du, "SLGetWindowsInformationDWORD empty");
    }
}

static void test_setup_mscms_rpc_mpr_idn_bt(void)
{
    typedef BOOL (WINAPI *fn_GuidsFromNameW)(LPCWSTR, GUID *, DWORD, PDWORD);
    fn_GuidsFromNameW pGfn = (fn_GuidsFromNameW)gpa(L"setupapi.dll", "SetupDiClassGuidsFromNameW");
    CHECK(pGfn != NULL, "setupapi export");
    if (pGfn) {
        GUID gs[4]; DWORD req = 0;
        static const GUID kDiskDrive = { 0x4D36E967u, 0xE325u, 0x11CEu, { 0xBF, 0xC1, 0x08, 0x00, 0x2B, 0xE1, 0x03, 0x18 } };
        CHECK(pGfn(L"DiskDrive", gs, 4, &req) && req == 1 && memcmp(&gs[0], &kDiskDrive, sizeof(GUID)) == 0,
              "SetupDiClassGuidsFromNameW DiskDrive");
    }

    typedef BOOL (WINAPI *fn_GetClrDirW)(LPCWSTR, LPWSTR, PDWORD);
    fn_GetClrDirW pClr = (fn_GetClrDirW)gpa(L"mscms.dll", "GetColorDirectoryW");
    CHECK(pClr != NULL, "mscms export");
    if (pClr) {
        WCHAR buf[MAX_PATH]; DWORD sz = sizeof(buf);
        SetLastError(SENTINEL);
        CHECK(pClr(NULL, buf, &sz) && GetLastError() == SENTINEL, "GetColorDirectoryW preserves gle");
    }

    typedef LONG (WINAPI *fn_BindFromStrW)(LPWSTR, void **);
    fn_BindFromStrW pBFrom = (fn_BindFromStrW)gpa(L"rpcrt4.dll", "RpcBindingFromStringBindingW");
    CHECK(pBFrom != NULL, "rpc export");
    if (pBFrom) {
        void *bh = NULL;
        WCHAR bad[] = L"not_a_valid_binding:::[[[";
        CHECK(pBFrom(bad, &bh) == 1706, "RpcBindingFromStringBindingW unclosed [ -> 1706");
    }

    typedef DWORD (WINAPI *fn_WNetConnW)(LPCWSTR, LPWSTR, LPDWORD);
    typedef DWORD (WINAPI *fn_WNetUnivW)(LPCWSTR, DWORD, LPVOID, LPDWORD);
    fn_WNetConnW pConn = (fn_WNetConnW)gpa(L"mpr.dll", "WNetGetConnectionW");
    fn_WNetUnivW pUniv = (fn_WNetUnivW)gpa(L"mpr.dll", "WNetGetUniversalNameW");
    CHECK(pConn && pUniv, "mpr exports");
    if (pConn && pUniv) {
        WCHAR rbuf[64]; BYTE ubuf[256];
        CHECK(pConn(L"C:", rbuf, NULL) == 2250u, "WNetGetConnectionW local NULL cch -> 2250");
        CHECK(pUniv(L"C:\\Windows", 1, ubuf, NULL) == 2250u, "WNetGetUniversalNameW local NULL sz -> 2250");
    }

    typedef int (WINAPI *fn_Idn)(DWORD, LPCWSTR, int, LPWSTR, int);
    fn_Idn pIdnA = (fn_Idn)gpa(L"normaliz.dll", "IdnToAscii");
    fn_Idn pIdnU = (fn_Idn)gpa(L"normaliz.dll", "IdnToUnicode");
    fn_Idn pIdnN = (fn_Idn)gpa(L"normaliz.dll", "IdnToNameprepUnicode");
    CHECK(pIdnA && pIdnU && pIdnN, "idn exports");
    if (pIdnA && pIdnU && pIdnN) {
        WCHAR out[128];
        SetLastError(SENTINEL);
        CHECK(pIdnA(2, L"bad_host!.com", -1, out, 128) == 0 && GetLastError() == 123u, "IdnToAscii STD3 bad");

        const WCHAR u_up[] = { L'M', 0x00DC, L'N', L'C', L'H', L'E', L'N', L'.', L'D', L'E', 0 };
        const WCHAR u_lo[] = { L'm', 0x00FC, L'n', L'c', L'h', L'e', L'n', L'.', L'd', L'e', 0 };
        int r = pIdnN(0, u_up, -1, out, 128);
        CHECK(r == 11 && wcscmp(out, u_lo) == 0, "IdnToNameprepUnicode upper");

        const WCHAR u_fw[] = { 0xFF21, 0xFF22, L'.', L'c', L'o', L'm', 0 };
        r = pIdnN(0, u_fw, -1, out, 128);
        CHECK(r == 7 && wcscmp(out, L"ab.com") == 0, "IdnToNameprepUnicode fullwidth");

        SetLastError(SENTINEL);
        r = pIdnU(0, L"xn--invalid---punycode", -1, out, 128);
        CHECK(r == 15 && GetLastError() == SENTINEL, "IdnToUnicode trailing hyphen allowed w/o STD3");
    }

    typedef struct { DWORD dwSize; } BT_PARAMS;
    typedef HANDLE (WINAPI *fn_BtFind)(const BT_PARAMS *, HANDLE *);
    fn_BtFind pBt = (fn_BtFind)gpa(L"bluetoothapis.dll", "BluetoothFindFirstRadio");
    CHECK(pBt != NULL, "bt export");
    if (pBt) {
        BT_PARAMS p = { sizeof(BT_PARAMS) };
        SetLastError(SENTINEL);
        CHECK(pBt(&p, NULL) == NULL && GetLastError() == 259u, "BluetoothFindFirstRadio NULL out -> NO_MORE_ITEMS");
    }
}

static void test_d3dcompiler(void)
{
    typedef HRESULT (WINAPI *fn_Compile)(const void *, SIZE_T, const char *, const void *, void *,
                                         const char *, const char *, UINT, UINT, void **, void **);
    typedef HRESULT (WINAPI *fn_Disasm)(const void *, SIZE_T, UINT, const char *, void **);
    typedef HRESULT (WINAPI *fn_Reflect)(const void *, SIZE_T, const GUID *, void **);
    typedef ULONG (WINAPI *fn_Rel)(void *);
    typedef const void * (WINAPI *fn_Ptr)(void *);
    typedef SIZE_T (WINAPI *fn_Sz)(void *);

    fn_Compile pComp = (fn_Compile)gpa(L"d3dcompiler_47.dll", "D3DCompile");
    fn_Disasm pDis = (fn_Disasm)gpa(L"d3dcompiler_47.dll", "D3DDisassemble");
    fn_Reflect pRefl = (fn_Reflect)gpa(L"d3dcompiler_47.dll", "D3DReflect");
    CHECK(pComp && pDis && pRefl, "d3dcompiler exports");
    if (!pComp || !pDis || !pRefl) return;

    void *code = NULL;
    CHECK(pComp(NULL, 10, NULL, NULL, NULL, "main", "vs_4_0", 0, 0, &code, NULL) == (HRESULT)0x8876086Cu,
          "D3DCompile NULL src + nonzero sz -> D3DERR_INVALIDCALL");
    CHECK(pComp(NULL, 0, NULL, NULL, NULL, "main", "vs_4_0", 0, 0, &code, NULL) == E_FAIL,
          "D3DCompile NULL src + zero sz -> E_FAIL");

    static const GUID kRefl = { 0x8D536CA1u, 0x0CCAu, 0x4956u, { 0xA8, 0x37, 0x78, 0x69, 0x63, 0x75, 0x55, 0x84 } };
    CHECK(pRefl("DXBC", 4, &kRefl, NULL) == E_FAIL, "D3DReflect NULL out -> E_FAIL");

    static const char hlsl[] = "float4 main(float4 p : POSITION) : SV_POSITION { return p; }\n";
    HRESULT hr = pComp(hlsl, sizeof(hlsl) - 1, "w984.hlsl", NULL, NULL, "main", "vs_4_0", 0, 0, &code, NULL);
    if (SUCCEEDED(hr) && code) {
        const uintptr_t *vt = *(const uintptr_t *const *)code;
        const void *bc = ((fn_Ptr)vt[3])(code);
        SIZE_T bsz = ((fn_Sz)vt[4])(code);
        void *dis = NULL;
        CHECK(pDis(bc, bsz, 4, "w984_comment_tag", &dis) == S_OK && dis != NULL, "D3DDisassemble comment");
        if (dis) {
            const uintptr_t *dvt = *(const uintptr_t *const *)dis;
            const char *txt = (const char *)((fn_Ptr)dvt[3])(dis);
            CHECK(txt && strstr(txt, "w984_comment_tag") != NULL, "D3DDisassemble contains comment");
            ((fn_Rel)dvt[2])(dis);
        }
        ((fn_Rel)vt[2])(code);
    }
}

int main(void)
{
    test_pdh();
    test_wevt();
    test_rm_wer_uenv_slc();
    test_setup_mscms_rpc_mpr_idn_bt();
    test_d3dcompiler();
    if (g_fails) {
        fprintf(stderr, "WAVE_984 FAIL (%d)\n", g_fails);
        return 1;
    }
    printf("WAVE_984 OK\n");
    return 0;
}
