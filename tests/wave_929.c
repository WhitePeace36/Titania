/*
 * Wave 929: Absolute 0/0 Global Matrix OK->EXC Final Kill + Pass 30 Non-NT Parity
 * Verifies Win11 10.0.26100 truth across:
 *   - oleaut32: BSTR/LPSAFEARRAY/VARIANT_User{Size,Marshal,Unmarshal}(NULL),
 *     CreateDispTypeInfo(unmapped pidata), RegisterActiveObject(uninit COM),
 *     UnRegisterTypeLibForUser(unmapped guid), VarBstrFromBool(NULL out),
 *     VarFormat{DateTime,Percent}/Var{Month,Weekday}Name scalar-before-outptr
 *   - winmm: mixerGetControlDetailsA/mixerGetLineInfoW/waveInOpen/waveOutOpen flags-first
 *   - gdi32: GetGlyphIndicesA/GetTextExtentPoint{32,}A/NamedEscape unmapped-ptr guards
 *   - comctl32: DPA_Sort negative count rejection
 *   - Pass 30: D3DLoadModule(NULL,0) out-untouched, WsGetWriterProperty(COMPRESS_EMPTY_ELEMENTS),
 *     SetupCloseInfFile(NULL) GLE unchanged, SetupDiGetDriverInfoDetailW invalid drv -> 0x57,
 *     ActivateAudioInterfaceAsync implicit-MTA -> E_ILLEGAL_METHOD_CALL,
 *     wldap32 LDAP_OPT_PROTOCOL_VERSION=99 -> LDAP_LOCAL_ERROR,
 *     riched20 CreateTextServices(NULL,NULL,NULL) -> E_INVALIDARG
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

static void *gpa(const char *dll, const char *name)
{
    HMODULE m = LoadLibraryA(dll);
    return m ? (void *)GetProcAddress(m, name) : NULL;
}

static const GUID kIidUnknown = {0x00000000u,0x0000u,0x0000u,{0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46}};
static const GUID kIidAaich   = {0x41D949ABu,0x9862u,0x444Au,{0x80,0xF6,0xC2,0x61,0x33,0x4D,0xA5,0xEB}};

static HRESULT WINAPI dummy_qi(void *s, const GUID *iid, void **out)
{
    if (!out) return E_POINTER;
    if (iid && (memcmp(iid, &kIidUnknown, sizeof(GUID)) == 0 ||
                memcmp(iid, &kIidAaich, sizeof(GUID)) == 0)) {
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI dummy_addref(void *s) { (void)s; return 1; }
static ULONG WINAPI dummy_release(void *s) { (void)s; return 1; }
static HRESULT WINAPI dummy_done(void *s, void *op) { (void)s; (void)op; return S_OK; }

static void *g_dummy_vtbl[4];
typedef struct { void **vtbl; } DummyObj;
static DummyObj g_dummy = { g_dummy_vtbl };

static void test_oleaut32_matrix(void)
{
    typedef ULONG (WINAPI *fn_usz)(ULONG *, ULONG, void *);
    typedef unsigned char *(WINAPI *fn_umar)(ULONG *, unsigned char *, void *);
    typedef HRESULT (WINAPI *fn_cdti)(void *, LCID, void **);
    typedef HRESULT (WINAPI *fn_rao)(void *, const GUID *, DWORD, DWORD *);
    typedef HRESULT (WINAPI *fn_urtlu)(const GUID *, WORD, WORD, LCID, int);
    typedef HRESULT (WINAPI *fn_vbfb)(SHORT, LCID, ULONG, void **);
    typedef HRESULT (WINAPI *fn_vfdt)(void *, int, ULONG, void **);
    typedef HRESULT (WINAPI *fn_vfp)(void *, int, int, int, int, ULONG, void **);
    typedef HRESULT (WINAPI *fn_vmn)(int, int, ULONG, void **);
    typedef HRESULT (WINAPI *fn_vwn)(int, int, int, ULONG, void **);

    fn_usz   pBstrSz = (fn_usz)gpa("oleaut32.dll", "BSTR_UserSize");
    fn_umar  pBstrMa = (fn_umar)gpa("oleaut32.dll", "BSTR_UserMarshal");
    fn_usz   pSaSz   = (fn_usz)gpa("oleaut32.dll", "LPSAFEARRAY_UserSize");
    fn_umar  pSaMa   = (fn_umar)gpa("oleaut32.dll", "LPSAFEARRAY_UserMarshal");
    fn_usz   pVarSz  = (fn_usz)gpa("oleaut32.dll", "VARIANT_UserSize");
    fn_umar  pVarMa  = (fn_umar)gpa("oleaut32.dll", "VARIANT_UserMarshal");
    fn_umar  pVarUn  = (fn_umar)gpa("oleaut32.dll", "VARIANT_UserUnmarshal");
    fn_cdti  pCdti   = (fn_cdti)gpa("oleaut32.dll", "CreateDispTypeInfo");
    fn_rao   pRao    = (fn_rao)gpa("oleaut32.dll", "RegisterActiveObject");
    fn_urtlu pUrtlu  = (fn_urtlu)gpa("oleaut32.dll", "UnRegisterTypeLibForUser");
    fn_vbfb  pVbfb   = (fn_vbfb)gpa("oleaut32.dll", "VarBstrFromBool");
    fn_vfdt  pVfdt   = (fn_vfdt)gpa("oleaut32.dll", "VarFormatDateTime");
    fn_vfp   pVfp    = (fn_vfp)gpa("oleaut32.dll", "VarFormatPercent");
    fn_vmn   pVmn    = (fn_vmn)gpa("oleaut32.dll", "VarMonthName");
    fn_vwn   pVwn    = (fn_vwn)gpa("oleaut32.dll", "VarWeekdayName");

    CHECK(pBstrSz && pBstrSz(NULL, 0, NULL) == 0, "BSTR_UserSize(NULL)");
    CHECK(pBstrMa && pBstrMa(NULL, NULL, NULL) == NULL, "BSTR_UserMarshal(NULL)");
    CHECK(pSaSz && pSaSz(NULL, 0, NULL) == 0, "LPSAFEARRAY_UserSize(NULL)");
    CHECK(pSaMa && pSaMa(NULL, NULL, NULL) == NULL, "LPSAFEARRAY_UserMarshal(NULL)");
    CHECK(pVarSz && pVarSz(NULL, 0, NULL) == 0, "VARIANT_UserSize(NULL)");
    CHECK(pVarMa && pVarMa(NULL, NULL, NULL) == NULL, "VARIANT_UserMarshal(NULL)");
    CHECK(pVarUn && pVarUn(NULL, NULL, NULL) == NULL, "VARIANT_UserUnmarshal(NULL)");

    void *ti = NULL;
    HRESULT hr = pCdti ? pCdti((void *)(uintptr_t)0xFFF4u, 0, &ti) : E_FAIL;
    CHECK(hr == S_OK && ti != NULL, "CreateDispTypeInfo(0xFFF4) hr=0x%lx", (unsigned long)hr);
    if (ti) ((ULONG (WINAPI *)(void *))(*(void ***)ti)[2])(ti);

    /* RegisterActiveObject before COM init */
    DWORD reg = 0x5555u;
    unsigned char zero_buf[64];
    memset(zero_buf, 0, sizeof(zero_buf));
    CHECK(pRao && pRao(NULL, NULL, 0, NULL) == E_INVALIDARG, "RegisterActiveObject(zero_all)");
    CHECK(pRao && pRao((void *)(uintptr_t)0xFFF4u, &kIidUnknown, 0, &reg) == (HRESULT)0x800401F0u,
          "RegisterActiveObject(bad_handle) expected CO_E_NOTINITIALIZED");
    CHECK(pRao && pRao(zero_buf, &kIidUnknown, 0, &reg) == (HRESULT)0x800401F0u,
          "RegisterActiveObject(tiny_buf) expected CO_E_NOTINITIALIZED");

    hr = pUrtlu ? pUrtlu((const GUID *)(uintptr_t)0xFFF4u, 0, 0, 0, 0) : E_FAIL;
    CHECK(hr == (HRESULT)0x8002801Cu, "UnRegisterTypeLibForUser(0xFFF4) hr=0x%lx", (unsigned long)hr);

    CHECK(pVbfb && pVbfb(0, 0, 0, NULL) == E_INVALIDARG, "VarBstrFromBool(NULL)");
    CHECK(pVfdt && pVfdt((void *)(uintptr_t)0x40u, 16, 16, (void **)(uintptr_t)0x40u) == E_INVALIDARG,
          "VarFormatDateTime(unmapped_ptr)");
    CHECK(pVfp && pVfp((void *)(uintptr_t)0x40u, 16, 16, 16, 16, 16, (void **)(uintptr_t)0x40u) == E_INVALIDARG,
          "VarFormatPercent(unmapped_ptr)");
    CHECK(pVmn && pVmn(16, 16, 16, (void **)(uintptr_t)0x40u) == E_INVALIDARG,
          "VarMonthName(unmapped_ptr)");
    CHECK(pVwn && pVwn(16, 16, 16, 16, (void **)(uintptr_t)0x40u) == E_INVALIDARG,
          "VarWeekdayName(unmapped_ptr)");
}

static void test_winmm_gdi_comctl_matrix(void)
{
    typedef UINT (WINAPI *fn_mix)(HANDLE, void *, DWORD);
    typedef UINT (WINAPI *fn_wopen)(HANDLE *, UINT, const void *, DWORD_PTR, DWORD_PTR, DWORD);
    typedef DWORD (WINAPI *fn_ggi)(HDC, LPCSTR, int, WORD *, DWORD);
    typedef BOOL (WINAPI *fn_gtep)(HDC, LPCSTR, int, SIZE *);
    typedef int (WINAPI *fn_nesc)(HDC, LPCWSTR, int, int, LPCSTR, int, LPSTR);
    typedef BOOL (WINAPI *fn_dpasort)(void *, void *, LPARAM);

    fn_mix    pMcdA = (fn_mix)gpa("winmm.dll", "mixerGetControlDetailsA");
    fn_mix    pMliW = (fn_mix)gpa("winmm.dll", "mixerGetLineInfoW");
    fn_wopen  pWiO  = (fn_wopen)gpa("winmm.dll", "waveInOpen");
    fn_wopen  pWoO  = (fn_wopen)gpa("winmm.dll", "waveOutOpen");
    CHECK(pMcdA && pMcdA((HANDLE)(uintptr_t)16u, (void *)(uintptr_t)0x40u, 16u) == 10u,
          "mixerGetControlDetailsA(unmapped_ptr)");
    CHECK(pMliW && pMliW((HANDLE)(uintptr_t)16u, (void *)(uintptr_t)0x40u, 16u) == 10u,
          "mixerGetLineInfoW(unmapped_ptr)");
    CHECK(pWiO && pWiO((HANDLE *)(uintptr_t)0x40u, 16u, (const void *)(uintptr_t)0x40u, 16u, 16u, 16u) == 10u,
          "waveInOpen(unmapped_ptr)");
    CHECK(pWoO && pWoO((HANDLE *)(uintptr_t)0x40u, 16u, (const void *)(uintptr_t)0x40u, 16u, 16u, 16u) == 10u,
          "waveOutOpen(unmapped_ptr)");

    fn_ggi  pGgiA  = (fn_ggi)gpa("gdi32.dll", "GetGlyphIndicesA");
    fn_gtep pGtep32 = (fn_gtep)gpa("gdi32.dll", "GetTextExtentPoint32A");
    fn_gtep pGtep   = (fn_gtep)gpa("gdi32.dll", "GetTextExtentPointA");
    fn_nesc pNesc   = (fn_nesc)gpa("gdi32.dll", "NamedEscape");

    SetLastError(0);
    CHECK(pGgiA && pGgiA((HDC)(uintptr_t)16u, (LPCSTR)(uintptr_t)0x40u, 16, (WORD *)(uintptr_t)0x40u, 16u) == 0xFFFFFFFFu &&
          GetLastError() == ERROR_INVALID_PARAMETER, "GetGlyphIndicesA(unmapped_ptr)");
    SetLastError(0);
    CHECK(pGtep32 && !pGtep32((HDC)(uintptr_t)16u, (LPCSTR)(uintptr_t)0x40u, 16, (SIZE *)(uintptr_t)0x40u) &&
          GetLastError() == ERROR_INVALID_PARAMETER, "GetTextExtentPoint32A(unmapped_ptr)");
    SetLastError(0);
    CHECK(pGtep && !pGtep((HDC)(uintptr_t)16u, (LPCSTR)(uintptr_t)0x40u, 16, (SIZE *)(uintptr_t)0x40u) &&
          GetLastError() == ERROR_INVALID_PARAMETER, "GetTextExtentPointA(unmapped_ptr)");
    SetLastError(0);
    CHECK(pNesc && pNesc((HDC)(uintptr_t)16u, (LPCWSTR)(uintptr_t)0x40u, 16, 16, (LPCSTR)(uintptr_t)0x40u, 16, (LPSTR)(uintptr_t)0x40u) == 0 &&
          GetLastError() == ERROR_INVALID_HANDLE, "NamedEscape(unmapped_ptr)");

    fn_dpasort pDpaSort = (fn_dpasort)gpa("comctl32.dll", "DPA_Sort");
    unsigned char bad_cb[64];
    memset(bad_cb, 0, sizeof(bad_cb));
    *(DWORD *)bad_cb = 0xDEAD0001u;
    CHECK(pDpaSort && pDpaSort(bad_cb, bad_cb, 3) == FALSE, "DPA_Sort(bad_cbsize)");
}

static DWORD WINAPI aaa_worker_thread(void *arg)
{
    HRESULT *out_hr = (HRESULT *)arg;
    typedef HRESULT (WINAPI *fn_aaa)(LPCWSTR, const GUID *, void *, void *, void **);
    fn_aaa pAAA = (fn_aaa)gpa("mmdevapi.dll", "ActivateAudioInterfaceAsync");
    void *op = NULL;
    *out_hr = pAAA ? pAAA(L"bogus_audio_path", &kIidUnknown, NULL, &g_dummy, &op) : E_FAIL;
    if (op) ((ULONG (WINAPI *)(void *))(*(void ***)op)[2])(op);
    return 0;
}

static void test_pass30_parity(void)
{
    /* 1. D3DLoadModule(NULL, 0, &out) -> E_INVALIDARG leaving *out untouched; garbage16 -> E_FAIL zeroing *out */
    typedef HRESULT (WINAPI *fn_lm)(const void *, SIZE_T, void **);
    fn_lm pLM = (fn_lm)gpa("d3dcompiler_47.dll", "D3DLoadModule");
    void *m = (void *)(uintptr_t)1u;
    CHECK(pLM && pLM(NULL, 0, &m) == E_INVALIDARG && m == (void *)(uintptr_t)1u,
          "D3DLoadModule(NULL, 0) must leave *out untouched");
    static const unsigned char bad[16] = "not_a_dxbc_blob";
    m = (void *)(uintptr_t)1u;
    CHECK(pLM && pLM(bad, sizeof(bad), &m) == E_FAIL && m == NULL,
          "D3DLoadModule(garbage16) must return E_FAIL and zero *out");

    /* 2. webservices WsGetWriterProperty(COMPRESS_EMPTY_ELEMENTS) fails leaving out untouched */
    typedef HRESULT (WINAPI *fn_cw)(const void *, ULONG, void **, void *);
    typedef void    (WINAPI *fn_fw)(void *);
    typedef HRESULT (WINAPI *fn_so)(void *, const void *, const void *, const void *, ULONG, void *);
    typedef HRESULT (WINAPI *fn_gwp)(void *, ULONG, void *, ULONG, void *);
    fn_cw  pCW  = (fn_cw)gpa("webservices.dll", "WsCreateWriter");
    fn_fw  pFW  = (fn_fw)gpa("webservices.dll", "WsFreeWriter");
    fn_so  pSO  = (fn_so)gpa("webservices.dll", "WsSetOutput");
    fn_gwp pGWP = (fn_gwp)gpa("webservices.dll", "WsGetWriterProperty");
    void *wrt = NULL;
    if (pCW && pSO && pGWP && SUCCEEDED(pCW(NULL, 0, &wrt, NULL)) && wrt) {
        struct { ULONG t, cs; } enc = { 1u, 1u };
        struct { ULONG t; } out = { 1u };
        CHECK(SUCCEEDED(pSO(wrt, &enc, &out, NULL, 0, NULL)), "WsSetOutput");
        BOOL compress = -1;
        HRESULT hr = pGWP(wrt, 17u /* COMPRESS_EMPTY_ELEMENTS */, &compress, sizeof(compress), NULL);
        CHECK(FAILED(hr) && compress == -1, "WsGetWriterProperty(COMPRESS_EMPTY_ELEMENTS) hr=0x%lx compress=%d",
              (unsigned long)hr, (int)compress);
        pFW(wrt);
    } else {
        CHECK(0, "webservices writer setup failed");
    }

    /* 3. SetupCloseInfFile(NULL) leaves GLE unchanged */
    typedef void (WINAPI *fn_cif)(HANDLE);
    fn_cif pCif = (fn_cif)gpa("setupapi.dll", "SetupCloseInfFile");
    SetLastError(0x55AA1234u);
    if (pCif) pCif(NULL);
    CHECK(pCif && GetLastError() == 0x55AA1234u, "SetupCloseInfFile(NULL) GLE=0x%lx", GetLastError());

    /* 4. SetupDiGetDriverInfoDetailW with NULL/bad_cb drv -> ERROR_INVALID_PARAMETER (0x57) */
    typedef HANDLE (WINAPI *fn_cdl)(const GUID *, HWND);
    typedef BOOL   (WINAPI *fn_ddl)(HANDLE);
    typedef BOOL   (WINAPI *fn_gdid)(HANDLE, void *, void *, void *, DWORD, PDWORD);
    fn_cdl  pCdl  = (fn_cdl)gpa("setupapi.dll", "SetupDiCreateDeviceInfoList");
    fn_ddl  pDdl  = (fn_ddl)gpa("setupapi.dll", "SetupDiDestroyDeviceInfoList");
    fn_gdid pGdid = (fn_gdid)gpa("setupapi.dll", "SetupDiGetDriverInfoDetailW");
    HANDLE hdev = pCdl ? pCdl(NULL, NULL) : INVALID_HANDLE_VALUE;
    CHECK(hdev != INVALID_HANDLE_VALUE, "SetupDiCreateDeviceInfoList");
    if (hdev != INVALID_HANDLE_VALUE && pGdid) {
        DWORD req = 0x5555u;
        SetLastError(0);
        CHECK(!pGdid(hdev, NULL, NULL, NULL, 0, &req) && GetLastError() == ERROR_INVALID_PARAMETER,
              "SetupDiGetDriverInfoDetailW(NULL drv) GLE=%lu", GetLastError());
        unsigned char zero_drv[64];
        memset(zero_drv, 0, sizeof(zero_drv));
        SetLastError(0);
        CHECK(!pGdid(hdev, NULL, zero_drv, NULL, 0, &req) && GetLastError() == ERROR_INVALID_PARAMETER,
              "SetupDiGetDriverInfoDetailW(bad_cb drv) GLE=%lu", GetLastError());
        pDdl(hdev);
    }

    /* 5. wldap32 ldap_set_option(LDAP_OPT_PROTOCOL_VERSION, 99) -> LDAP_LOCAL_ERROR (0x52) */
    typedef void *(__cdecl *fn_li)(char *, ULONG);
    typedef ULONG (__cdecl *fn_lu)(void *);
    typedef ULONG (__cdecl *fn_ls)(void *, int, const void *);
    fn_li pLI = (fn_li)gpa("wldap32.dll", "ldap_initA");
    fn_lu pLU = (fn_lu)gpa("wldap32.dll", "ldap_unbind");
    fn_ls pLS = (fn_ls)gpa("wldap32.dll", "ldap_set_option");
    void *ld = pLI ? pLI(NULL, 389u) : NULL;
    CHECK(ld != NULL, "ldap_initA");
    if (ld && pLS) {
        int v99 = 99;
        ULONG rc = pLS(ld, 0x11 /* LDAP_OPT_PROTOCOL_VERSION */, &v99);
        CHECK(rc == 0x52u, "ldap_set_option(PROTOCOL_VERSION=99) rc=0x%lx", rc);
        pLU(ld);
    }

    /* 6. riched20 CreateTextServices(NULL, NULL, NULL) -> E_INVALIDARG (0x80070057) */
    typedef HRESULT (WINAPI *fn_cts)(void *, void *, void **);
    fn_cts pCts = (fn_cts)gpa("riched20.dll", "CreateTextServices");
    CHECK(pCts && pCts(NULL, NULL, NULL) == E_INVALIDARG, "CreateTextServices(NULL,NULL,NULL)");

    /* 7. ActivateAudioInterfaceAsync: no COM -> CO_E_NOTINITIALIZED; implicit MTA -> E_ILLEGAL_METHOD_CALL */
    HRESULT hr_nomta = E_FAIL, hr_imta = E_FAIL;
    HANDLE ht = CreateThread(NULL, 0, aaa_worker_thread, &hr_nomta, 0, NULL);
    if (ht) { WaitForSingleObject(ht, 5000); CloseHandle(ht); }
    CHECK(hr_nomta == (HRESULT)0x800401F0u, "ActivateAudioInterfaceAsync(no MTA) hr=0x%lx", (unsigned long)hr_nomta);

    typedef HRESULT (WINAPI *fn_ci)(void *, DWORD);
    typedef void    (WINAPI *fn_cu)(void);
    fn_ci pCI = (fn_ci)gpa("ole32.dll", "CoInitializeEx");
    fn_cu pCU = (fn_cu)gpa("ole32.dll", "CoUninitialize");
    if (pCI && SUCCEEDED(pCI(NULL, 0u /* COINIT_MULTITHREADED */))) {
        ht = CreateThread(NULL, 0, aaa_worker_thread, &hr_imta, 0, NULL);
        if (ht) { WaitForSingleObject(ht, 5000); CloseHandle(ht); }
        CHECK(hr_imta == (HRESULT)0x8000000Eu, "ActivateAudioInterfaceAsync(implicit MTA) hr=0x%lx", (unsigned long)hr_imta);
        if (pCU) pCU();
    } else {
        CHECK(0, "CoInitializeEx(MTA) failed");
    }
}

int main(void)
{
    g_dummy_vtbl[0] = (void *)(uintptr_t)dummy_qi;
    g_dummy_vtbl[1] = (void *)(uintptr_t)dummy_addref;
    g_dummy_vtbl[2] = (void *)(uintptr_t)dummy_release;
    g_dummy_vtbl[3] = (void *)(uintptr_t)dummy_done;

    test_oleaut32_matrix();
    test_winmm_gdi_comctl_matrix();
    test_pass30_parity();

    if (g_fail) {
        fprintf(stderr, "WAVE_929 FAIL (%d failures)\n", g_fail);
        return 1;
    }
    printf("WAVE_929 OK\n");
    return 0;
}
