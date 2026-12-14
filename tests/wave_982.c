/*
 * wave_982.c: Sweep Pack 21 Win11 10.0.26100 behavioral parity regression test
 * covering WinMM/MMIO, MSACM32, MSDMO, DirectShow/Quartz/DevEnum, DirectInput8,
 * and XInput 1.4.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

#define COM_VT(obj)             (*(const uintptr_t *const *)(obj))
#define COM_FN(fn_t, obj, slot) ((fn_t)(COM_VT(obj)[(slot)]))

static void *gpa(const WCHAR *dll, const char *fn)
{
    HMODULE m = GetModuleHandleW(dll);
    if (!m) m = LoadLibraryW(dll);
    return m ? (void *)(uintptr_t)GetProcAddress(m, fn) : NULL;
}

static void com_release(void *p)
{
    if (!p) return;
    typedef ULONG (STDMETHODCALLTYPE *fn_Rel)(void *);
    COM_FN(fn_Rel, p, 2)(p);
}

#pragma pack(push, 1)
typedef struct {
    DWORD dwFlags, fccIOProc;
    void *pIOProc;
    UINT wErrorRet;
    HANDLE htask;
    LONG cchBuffer;
    char *pchBuffer, *pchNext, *pchEndRead, *pchEndWrite;
    LONG lBufOffset, lDiskOffset;
    DWORD adwInfo[3], dwReserved1, dwReserved2;
    HANDLE hmmio;
} W982_MMIOINFO;

typedef struct {
    DWORD dwSize, dwFlags, dwXpos, dwYpos, dwZpos, dwRpos, dwUpos, dwVpos;
    DWORD dwButtons, dwButtonNumber, dwPOV, dwReserved1, dwReserved2;
} W982_JOYINFOEX;

typedef struct {
    WORD wFormatTag, nChannels;
    DWORD nSamplesPerSec, nAvgBytesPerSec;
    WORD nBlockAlign, wBitsPerSample, cbSize;
} W982_WFX;

typedef struct {
    DWORD cbStruct, dwFormatTagIndex, dwFormatTag, cbFormatSize, fdwSupport, cStandardFormats;
    WCHAR szFormatTag[48];
} W982_ACMTAGW;
#pragma pack(pop)

typedef struct { LONG cBuffers, cbBuffer, cbAlign, cbPrefix; } W982_ALLOC_PROPS;
typedef struct { WORD VirtualKey; WCHAR Unicode; WORD Flags; BYTE UserIndex, HidCode; } W982_XKEY;

static const GUID W982_GUID_NULL = { 0, 0, 0, { 0,0,0,0,0,0,0,0 } };
static const GUID W982_IID_BAD   = { 0x11223344u, 0x5566u, 0x7788u, { 0x99,0xAA,0xBB,0xCC,0xDD,0xEE,0xFF,0x21 } };
static const GUID W982_DMOCAT_ADEC = { 0x57F2DB8Bu, 0xE6BBu, 0x4513u, { 0x9D,0x43,0xDC,0xD2,0xA6,0x59,0x31,0x25 } };
static const GUID W982_CLSID_FG    = { 0xE436EBB3u, 0x524Fu, 0x11CEu, { 0x9F,0x53,0x00,0x20,0xAF,0x0B,0xA7,0x70 } };
static const GUID W982_CLSID_ASYNC = { 0xE436EBB5u, 0x524Fu, 0x11CEu, { 0x9F,0x53,0x00,0x20,0xAF,0x0B,0xA7,0x70 } };
static const GUID W982_CLSID_ALLOC = { 0x1E651CC0u, 0xB199u, 0x11D0u, { 0x82,0x12,0x00,0xC0,0x4F,0xC3,0x2C,0x45 } };
static const GUID W982_CLSID_DE    = { 0x62BE5D10u, 0x60EBu, 0x11D0u, { 0xBD,0x3B,0x00,0xA0,0xC9,0x11,0xCE,0x86 } };
static const GUID W982_IID_GB      = { 0x56A868A9u, 0x0AD4u, 0x11CEu, { 0xB0,0x3A,0x00,0x20,0xAF,0x0B,0xA7,0x70 } };
static const GUID W982_IID_BF      = { 0x56A86895u, 0x0AD4u, 0x11CEu, { 0xB0,0x3A,0x00,0x20,0xAF,0x0B,0xA7,0x70 } };
static const GUID W982_IID_MC      = { 0x56A868B1u, 0x0AD4u, 0x11CEu, { 0xB0,0x3A,0x00,0x20,0xAF,0x0B,0xA7,0x70 } };
static const GUID W982_IID_ME      = { 0x56A868B6u, 0x0AD4u, 0x11CEu, { 0xB0,0x3A,0x00,0x20,0xAF,0x0B,0xA7,0x70 } };
static const GUID W982_IID_MS      = { 0x36B73880u, 0xC2C8u, 0x11CFu, { 0x8B,0x46,0x00,0x80,0x5F,0x6C,0xEF,0x60 } };
static const GUID W982_IID_MP      = { 0x56A868B2u, 0x0AD4u, 0x11CEu, { 0xB0,0x3A,0x00,0x20,0xAF,0x0B,0xA7,0x70 } };
static const GUID W982_IID_ALLOC   = { 0x56A8689Cu, 0x0AD4u, 0x11CEu, { 0xB0,0x3A,0x00,0x20,0xAF,0x0B,0xA7,0x70 } };
static const GUID W982_IID_DE      = { 0x29840822u, 0x5B84u, 0x11D0u, { 0xBD,0x3B,0x00,0xA0,0xC9,0x11,0xCE,0x86 } };
static const GUID W982_TF_MEDIA    = { 0x7B785574u, 0x8C82u, 0x11CFu, { 0xBC,0x0C,0x00,0xAA,0x00,0xAC,0x74,0xF6 } };
static const GUID W982_TF_SAMPLE   = { 0x7B785572u, 0x8C82u, 0x11CFu, { 0xBC,0x0C,0x00,0xAA,0x00,0xAC,0x74,0xF6 } };
static const GUID W982_IID_DI8W    = { 0xBF798031u, 0x483Au, 0x4DA2u, { 0xAA,0x99,0x5D,0x64,0xED,0x36,0x97,0x00 } };
static const GUID W982_GUID_KBD    = { 0x6F1D2B61u, 0xD5A0u, 0x11CFu, { 0xBF,0xC7,0x44,0x45,0x53,0x54,0x00,0x00 } };

static void test_winmm(void)
{
    typedef HANDLE (WINAPI *fn_mmioOpenW)(LPWSTR, W982_MMIOINFO *, DWORD);
    typedef LONG   (WINAPI *fn_mmioSeek)(HANDLE, LONG, int);
    typedef UINT   (WINAPI *fn_mmioClose)(HANDLE, UINT);
    typedef UINT   (WINAPI *fn_joyCapsW)(UINT_PTR, void *, UINT);
    typedef UINT   (WINAPI *fn_joyPosEx)(UINT, W982_JOYINFOEX *);
    typedef BOOL   (WINAPI *fn_mciErrW)(DWORD, LPWSTR, UINT);
    typedef BOOL   (WINAPI *fn_mciErrA)(DWORD, LPSTR, UINT);
    typedef BOOL   (WINAPI *fn_playW)(LPCWSTR, HMODULE, DWORD);

    fn_mmioOpenW pOpen  = (fn_mmioOpenW)gpa(L"winmm.dll", "mmioOpenW");
    fn_mmioSeek  pSeek  = (fn_mmioSeek)gpa(L"winmm.dll", "mmioSeek");
    fn_mmioClose pClose = (fn_mmioClose)gpa(L"winmm.dll", "mmioClose");
    fn_joyCapsW  pJCaps = (fn_joyCapsW)gpa(L"winmm.dll", "joyGetDevCapsW");
    fn_joyPosEx  pJPos  = (fn_joyPosEx)gpa(L"winmm.dll", "joyGetPosEx");
    fn_mciErrW   pMciW  = (fn_mciErrW)gpa(L"winmm.dll", "mciGetErrorStringW");
    fn_mciErrA   pMciA  = (fn_mciErrA)gpa(L"winmm.dll", "mciGetErrorStringA");
    fn_playW     pPlayW = (fn_playW)gpa(L"winmm.dll", "PlaySoundW");
    CHECK(pOpen && pSeek && pClose && pJCaps && pJPos && pMciW && pMciA && pPlayW, "winmm exports");

    /* mmioSeek unknown origin falls through to SEEK_SET on memory IO */
    char mem[256] = { 0 };
    W982_MMIOINFO mi;
    memset(&mi, 0, sizeof(mi));
    mi.fccIOProc = (DWORD)('M' | ('E' << 8) | ('M' << 16) | (' ' << 24));
    mi.pchBuffer = mem;
    mi.cchBuffer = (LONG)sizeof(mem);
    HANDLE hm = pOpen(NULL, &mi, 2u);
    CHECK(hm != NULL, "mmioOpenW MEM");
    if (hm) {
        CHECK(pSeek(hm, 16, SEEK_SET) == 16, "mmioSeek SET");
        CHECK(pSeek(hm, 0, 99) == 0, "mmioSeek bad origin -> 0");
        pClose(hm, 0);
    }

    /* joyGetDevCapsW & joyGetPosEx Win11 error codes */
    BYTE jbuf[800] = { 0 };
    CHECK(pJCaps(99u, jbuf, 728) == 6u /* MMSYSERR_NODRIVER */, "joyGetDevCapsW bad id");
    W982_JOYINFOEX ji;
    memset(&ji, 0, sizeof(ji));
    ji.dwSize = (DWORD)sizeof(ji);
    ji.dwFlags = 0xFFu;
    CHECK(pJPos(0u, &ji) == 165u /* JOYERR_PARMS */, "joyGetPosEx unconfigured slot 0");
    CHECK(pJPos(0u, NULL) == 165u /* JOYERR_PARMS */, "joyGetPosEx NULL");

    /* mciGetErrorStringW/A cch=0/1 and driver error (HIWORD != 0) */
    WCHAR wbuf[128] = { 0 };
    char  abuf[128] = { 0 };
    CHECK(pMciW(0x123456u, wbuf, 128) == TRUE && wbuf[0] != 0, "mciGetErrorStringW HIWORD!=0");
    CHECK(pMciW(0xFFFFu, wbuf, 128) == FALSE, "mciGetErrorStringW 0xFFFF");
    CHECK(pMciW(257u, wbuf, 0) == TRUE, "mciGetErrorStringW cch=0");
    wbuf[0] = L'X';
    CHECK(pMciW(257u, wbuf, 1) == FALSE && wbuf[0] == 0, "mciGetErrorStringW cch=1");
    CHECK(pMciW(257u, wbuf, 4) == TRUE, "mciGetErrorStringW cch=4");
    CHECK(pMciA(257u, abuf, 0) == TRUE, "mciGetErrorStringA cch=0");
    abuf[0] = 'X';
    CHECK(pMciA(257u, abuf, 1) == FALSE && abuf[0] == 0, "mciGetErrorStringA cch=1");

    /* PlaySoundW rejects invalid flags even with NULL sound */
    CHECK(pPlayW(NULL, NULL, 0) == TRUE, "PlaySoundW stop");
    CHECK(pPlayW(NULL, NULL, 0xFFFFFFFFu) == FALSE, "PlaySoundW bad flags");
}

static void test_msacm_msdmo(void)
{
    typedef UINT (WINAPI *fn_acmMetrics)(HANDLE, UINT, void *);
    typedef UINT (WINAPI *fn_acmTagW)(HANDLE, W982_ACMTAGW *, DWORD);
    typedef UINT (WINAPI *fn_acmOpen)(HANDLE *, HANDLE, W982_WFX *, W982_WFX *, void *, DWORD_PTR, DWORD_PTR, DWORD);
    typedef UINT (WINAPI *fn_acmSize)(HANDLE, DWORD, DWORD *, DWORD);
    typedef UINT (WINAPI *fn_acmClose)(HANDLE, DWORD);

    fn_acmMetrics pMet   = (fn_acmMetrics)gpa(L"msacm32.dll", "acmMetrics");
    fn_acmTagW    pTagW  = (fn_acmTagW)gpa(L"msacm32.dll", "acmFormatTagDetailsW");
    fn_acmOpen    pOpen  = (fn_acmOpen)gpa(L"msacm32.dll", "acmStreamOpen");
    fn_acmSize    pSize  = (fn_acmSize)gpa(L"msacm32.dll", "acmStreamSize");
    fn_acmClose   pClose = (fn_acmClose)gpa(L"msacm32.dll", "acmStreamClose");
    CHECK(pMet && pTagW && pOpen && pSize && pClose, "msacm32 exports");

    DWORD v = 0xDEADBEEFu;
    CHECK(pMet(NULL, 51u /* ACM_METRIC_MAX_SIZE_FILTER */, &v) == 512u /* ACMERR_NOTPOSSIBLE */,
          "acmMetrics MAX_SIZE_FILTER -> ACMERR_NOTPOSSIBLE");

    W982_ACMTAGW td;
    memset(&td, 0, sizeof(td));
    td.cbStruct = (DWORD)sizeof(td);
    td.dwFormatTagIndex = 99999u;
    CHECK(pTagW(NULL, &td, 0u /* INDEX */) == 5u /* MMSYSERR_INVALHANDLE */,
          "acmFormatTagDetailsW(NULL, INDEX) -> INVALHANDLE");

    W982_WFX s = { 1, 2, 44100, 176400, 4, 16, 0 };
    W982_WFX d = { 1, 1, 22050, 22050, 1, 8, 0 };
    HANDLE has = NULL;
    CHECK(pOpen(&has, NULL, &s, &d, NULL, 0, 0, 4u) == 0 && has != NULL, "acmStreamOpen");
    if (has) {
        DWORD out = 99;
        CHECK(pSize(has, 0, &out, 0u) == 11u /* MMSYSERR_INVALPARAM */, "acmStreamSize(0) -> INVALPARAM");
        pClose(has, 0);
    }

    typedef HRESULT (WINAPI *fn_DMOEnum)(const GUID *, DWORD, DWORD, const void *, DWORD, const void *, void **);
    typedef HRESULT (STDMETHODCALLTYPE *fn_Clone)(void *, void **);
    fn_DMOEnum pDmoEnum = (fn_DMOEnum)gpa(L"msdmo.dll", "DMOEnum");
    CHECK(pDmoEnum != NULL, "DMOEnum export");
    if (pDmoEnum) {
        void *pe = NULL;
        CHECK(pDmoEnum(&W982_DMOCAT_ADEC, 0, 0, NULL, 0, NULL, &pe) == S_OK && pe != NULL, "DMOEnum");
        if (pe) {
            void *cl = (void *)(uintptr_t)1;
            CHECK(COM_FN(fn_Clone, pe, 6)(pe, &cl) == E_NOTIMPL && cl == NULL, "IEnumDMO::Clone -> E_NOTIMPL");
            com_release(pe);
        }
    }
}

static void test_dshow(void)
{
    typedef HRESULT (WINAPI *fn_CoInit)(void *, DWORD);
    typedef void    (WINAPI *fn_CoUninit)(void);
    typedef HRESULT (WINAPI *fn_CoCreate)(const GUID *, void *, DWORD, const GUID *, void **);
    typedef HRESULT (STDMETHODCALLTYPE *fn_QI)(void *, const GUID *, void **);
    typedef HRESULT (STDMETHODCALLTYPE *fn_AddF)(void *, void *, LPCWSTR);
    typedef HRESULT (STDMETHODCALLTYPE *fn_RemF)(void *, void *);
    typedef HRESULT (STDMETHODCALLTYPE *fn_SetDefSync)(void *);
    typedef HRESULT (STDMETHODCALLTYPE *fn_RenderFile)(void *, LPCWSTR, LPCWSTR);
    typedef HRESULT (STDMETHODCALLTYPE *fn_AddSrc)(void *, LPCWSTR, LPCWSTR, void **);
    typedef HRESULT (STDMETHODCALLTYPE *fn_GetEv)(void *, LONG *, LONG_PTR *, LONG_PTR *, LONG);
    typedef HRESULT (STDMETHODCALLTYPE *fn_MSFmt)(void *, const GUID *);
    typedef HRESULT (STDMETHODCALLTYPE *fn_MSLL)(void *, LONGLONG *);
    typedef HRESULT (STDMETHODCALLTYPE *fn_MSGet2)(void *, LONGLONG *, LONGLONG *);
    typedef HRESULT (STDMETHODCALLTYPE *fn_MSRate)(void *, double);
    typedef HRESULT (STDMETHODCALLTYPE *fn_MSConv)(void *, LONGLONG *, const GUID *, LONGLONG, const GUID *);
    typedef HRESULT (STDMETHODCALLTYPE *fn_MPGetD)(void *, double *);
    typedef HRESULT (STDMETHODCALLTYPE *fn_MPPutD)(void *, double);
    typedef HRESULT (STDMETHODCALLTYPE *fn_SetProps)(void *, W982_ALLOC_PROPS *, W982_ALLOC_PROPS *);
    typedef HRESULT (STDMETHODCALLTYPE *fn_CreateEnum)(void *, const GUID *, void **, DWORD);

    fn_CoInit   pInit   = (fn_CoInit)gpa(L"ole32.dll", "CoInitializeEx");
    fn_CoUninit pUninit = (fn_CoUninit)gpa(L"ole32.dll", "CoUninitialize");
    fn_CoCreate pCreate = (fn_CoCreate)gpa(L"ole32.dll", "CoCreateInstance");
    CHECK(pInit && pUninit && pCreate, "ole32 exports");
    if (!pInit || !pCreate) return;
    HRESULT hrInit = pInit(NULL, 0);

    void *pGB = NULL;
    CHECK(pCreate(&W982_CLSID_FG, NULL, 1u, &W982_IID_GB, &pGB) == S_OK && pGB != NULL, "CoCreate FilterGraph");
    if (pGB) {
        void *pAsync = NULL;
        CHECK(pCreate(&W982_CLSID_ASYNC, NULL, 1u, &W982_IID_BF, &pAsync) == S_OK && pAsync != NULL, "CoCreate AsyncReader");
        if (pAsync) {
            CHECK(COM_FN(fn_AddF, pGB, 3)(pGB, pAsync, L"A") == S_OK, "AddFilter");
            CHECK(COM_FN(fn_RemF, pGB, 4)(pGB, pAsync) == S_OK, "RemoveFilter 1");
            CHECK(COM_FN(fn_RemF, pGB, 4)(pGB, pAsync) == S_OK, "RemoveFilter again -> S_OK");
            com_release(pAsync);
        }

        CHECK(COM_FN(fn_RenderFile, pGB, 13)(pGB, L"C:\\__w982_missing_dir__\\missing.wav", NULL) == (HRESULT)0x80040216u,
              "RenderFile missing path -> VFW_E_NOT_FOUND");
        void *pSrc = NULL;
        CHECK(COM_FN(fn_AddSrc, pGB, 14)(pGB, L"C:\\__w982_missing_dir__\\missing.wav", L"S", &pSrc) == (HRESULT)0x80040216u,
              "AddSourceFilter missing path -> VFW_E_NOT_FOUND");

        /* SetDefaultSyncSource posts EC_CLOCK_CHANGED */
        CHECK(COM_FN(fn_SetDefSync, pGB, 10)(pGB) == S_OK, "SetDefaultSyncSource");
        void *pME = NULL;
        if (COM_FN(fn_QI, pGB, 0)(pGB, &W982_IID_ME, &pME) == S_OK && pME) {
            LONG evc = 0; LONG_PTR p1 = 0, p2 = 0;
            CHECK(COM_FN(fn_GetEv, pME, 8)(pME, &evc, &p1, &p2, 0) == S_OK && evc == 0x0D /* EC_CLOCK_CHANGED */,
                  "GetEvent after SetDefaultSyncSource -> S_OK EC_CLOCK_CHANGED");
            com_release(pME);
        }

        void *pMS = NULL;
        if (COM_FN(fn_QI, pGB, 0)(pGB, &W982_IID_MS, &pMS) == S_OK && pMS) {
            CHECK(COM_FN(fn_MSFmt, pMS, 9)(pMS, &W982_TF_SAMPLE) == E_NOTIMPL, "MS SetTimeFormat sample");
            CHECK(COM_FN(fn_MSFmt, pMS, 9)(pMS, &W982_IID_BAD) == E_NOTIMPL, "MS SetTimeFormat bad");
            LONGLONG v1 = -1, v2 = -1;
            CHECK(COM_FN(fn_MSLL, pMS, 10)(pMS, &v1) == E_NOTIMPL && v1 == 0, "MS GetDuration zeros out");
            v1 = -1; v2 = -1;
            CHECK(COM_FN(fn_MSGet2, pMS, 16)(pMS, &v1, &v2) == E_NOTIMPL && v1 == -1 && v2 == -1, "MS GetAvailable empty");
            v1 = -1;
            CHECK(COM_FN(fn_MSLL, pMS, 19)(pMS, &v1) == E_NOTIMPL, "MS GetPreroll empty");
            CHECK(COM_FN(fn_MSRate, pMS, 17)(pMS, 1.0) == S_OK, "MS SetRate(1.0) empty");
            CHECK(COM_FN(fn_MSRate, pMS, 17)(pMS, 2.0) == E_NOTIMPL, "MS SetRate(2.0) empty");
            CHECK(COM_FN(fn_MSRate, pMS, 17)(pMS, 0.0) == E_INVALIDARG, "MS SetRate(0.0)");
            CHECK(COM_FN(fn_MSRate, pMS, 17)(pMS, -1.0) == E_NOTIMPL, "MS SetRate(-1.0) empty");
            LONGLONG dst = -1;
            CHECK(COM_FN(fn_MSConv, pMS, 13)(pMS, &dst, &W982_IID_BAD, 100LL, &W982_TF_MEDIA) == E_NOTIMPL, "MS ConvertTimeFormat bad");
            com_release(pMS);
        }

        void *pMP = NULL;
        if (COM_FN(fn_QI, pGB, 0)(pGB, &W982_IID_MP, &pMP) == S_OK && pMP) {
            double d = -1.0;
            CHECK(COM_FN(fn_MPGetD, pMP, 7)(pMP, &d) == E_NOTIMPL && d == 0.0, "MP get_Duration zeros out");
            CHECK(COM_FN(fn_MPPutD, pMP, 14)(pMP, 1.0) == S_OK, "MP put_Rate(1.0)");
            CHECK(COM_FN(fn_MPPutD, pMP, 14)(pMP, 0.0) == E_INVALIDARG, "MP put_Rate(0.0)");
            CHECK(COM_FN(fn_MPPutD, pMP, 14)(pMP, -1.0) == E_NOTIMPL, "MP put_Rate(-1.0)");
            com_release(pMP);
        }
        com_release(pGB);
    }

    /* IMemAllocator SetProperties with negative cBuffers */
    void *pAlloc = NULL;
    CHECK(pCreate(&W982_CLSID_ALLOC, NULL, 1u, &W982_IID_ALLOC, &pAlloc) == S_OK && pAlloc != NULL, "CoCreate MemAllocator");
    if (pAlloc) {
        W982_ALLOC_PROPS req = { -1, 1024, 1, 0 }, act = { 0, 0, 0, 0 };
        CHECK(COM_FN(fn_SetProps, pAlloc, 3)(pAlloc, &req, &act) == S_OK, "IMemAllocator::SetProperties cBuffers=-1");
        com_release(pAlloc);
    }

    /* SystemDeviceEnum CreateClassEnumerator(GUID_NULL) -> S_OK + NONNULL */
    void *pDE = NULL;
    CHECK(pCreate(&W982_CLSID_DE, NULL, 1u, &W982_IID_DE, &pDE) == S_OK && pDE != NULL, "CoCreate SystemDeviceEnum");
    if (pDE) {
        void *pMon = NULL;
        CHECK(COM_FN(fn_CreateEnum, pDE, 3)(pDE, &W982_GUID_NULL, &pMon, 0) == S_OK && pMon != NULL,
              "CreateClassEnumerator(GUID_NULL) -> S_OK + NONNULL");
        if (pMon) com_release(pMon);
        pMon = (void *)(uintptr_t)1;
        CHECK(COM_FN(fn_CreateEnum, pDE, 3)(pDE, &W982_IID_BAD, &pMon, 0) == S_FALSE && pMon == NULL,
              "CreateClassEnumerator(bogus) -> S_FALSE + NULL");
        com_release(pDE);
    }

    if (SUCCEEDED(hrInit) && pUninit) pUninit();
}

static void test_dinput_xinput(void)
{
    typedef HRESULT (WINAPI *fn_DI8Create)(HINSTANCE, DWORD, const GUID *, void **, void *);
    typedef HRESULT (STDMETHODCALLTYPE *fn_CreateDev)(void *, const GUID *, void **, void *);
    typedef HRESULT (STDMETHODCALLTYPE *fn_GetProp)(void *, const GUID *, void *);
    typedef HRESULT (STDMETHODCALLTYPE *fn_SetProp)(void *, const GUID *, const void *);

    fn_DI8Create pDI8 = (fn_DI8Create)gpa(L"dinput8.dll", "DirectInput8Create");
    CHECK(pDI8 != NULL, "DirectInput8Create export");
    if (pDI8) {
        void *pDI = NULL;
        CHECK(pDI8(GetModuleHandleW(NULL), 0x0800u, &W982_IID_DI8W, &pDI, NULL) == S_OK && pDI != NULL, "DI8Create");
        if (pDI) {
            void *pKbd = NULL;
            CHECK(COM_FN(fn_CreateDev, pDI, 3)(pDI, &W982_GUID_KBD, &pKbd, NULL) == S_OK && pKbd != NULL, "CreateDevice kbd");
            if (pKbd) {
                const GUID *propBuf = (const GUID *)(uintptr_t)1u;
                CHECK(COM_FN(fn_GetProp, pKbd, 5)(pKbd, propBuf, NULL) == E_INVALIDARG, "DI8 GetProperty(NULL) -> E_INVALIDARG");
                CHECK(COM_FN(fn_SetProp, pKbd, 6)(pKbd, propBuf, NULL) == E_INVALIDARG, "DI8 SetProperty(NULL) -> E_INVALIDARG");
                com_release(pKbd);
            }
            com_release(pDI);
        }
    }

    typedef DWORD (WINAPI *fn_XGetKey)(DWORD, DWORD, W982_XKEY *);
    fn_XGetKey pXKey = (fn_XGetKey)gpa(L"xinput1_4.dll", "XInputGetKeystroke");
    CHECK(pXKey != NULL, "XInputGetKeystroke export");
    if (pXKey) {
        W982_XKEY ks;
        memset(&ks, 0, sizeof(ks));
        CHECK(pXKey(0xFFu /* XUSER_INDEX_ANY */, 0, &ks) == 0x10D2u /* ERROR_EMPTY */,
              "XInputGetKeystroke(XUSER_INDEX_ANY) -> ERROR_EMPTY");
        CHECK(pXKey(0u, 0, &ks) == 0x48Fu /* ERROR_DEVICE_NOT_CONNECTED */,
              "XInputGetKeystroke(0) -> ERROR_DEVICE_NOT_CONNECTED");
    }
}

int main(void)
{
    test_winmm();
    test_msacm_msdmo();
    test_dshow();
    test_dinput_xinput();
    if (g_fail) {
        printf("WAVE_982 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("WAVE_982 OK\n");
    return 0;
}
