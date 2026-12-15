/*
 * sweep52_oracle.c - Sweep Pack 52: Multi-Step Core Library Fuzzer #18
 *
 * Covers 5 UIAutomation, ATL Thunks, Video-for-Windows, RAS/LDAP/DHCP & SCard/WLAN/DXCore libraries (200 x 5 = 1,000 steps):
 *   1. fuzz.uia  (200 steps): uiautomationcore.dll (UiaLookupId Property/Pattern/ControlType/Event,
 *                             UiaClientsAreListening, CLSID_CUIAutomation IUIAutomation:
 *                             CreateTrueCondition, CreateFalseCondition, CreatePropertyCondition,
 *                             CreateAndCondition, CreateOrCondition, CreateNotCondition)
 *   2. fuzz.atl  (200 steps): atlthunk.dll (AtlThunk_AllocateData, AtlThunk_InitData,
 *                             AtlThunk_DataToCode, executing real JIT-generated Win32 stdcall
 *                             thunks with stateful arguments & return values, AtlThunk_FreeData)
 *   3. fuzz.vfw  (200 steps): avifil32.dll (AVIFileInit/AVIFileExit) + msvfw32.dll
 *                             (DrawDibOpen/DrawDibBegin/DrawDibEnd/DrawDibClose, ICOpen/ICClose
 *                             invalid codec)
 *   4. fuzz.net3 (200 steps): wldap32.dll (ldap_initW, ldap_set_optionW/ldap_get_optionW
 *                             LDAP_OPT_PROTOCOL_VERSION/TIMELIMIT/SIZELIMIT, ldap_unbind,
 *                             LdapMapErrorToWin32) + rasapi32.dll (RasValidateEntryNameW,
 *                             RasGetErrorStringW) + dhcpcsvc.dll (DhcpCApiInitialize/Cleanup)
 *   5. fuzz.hw   (200 steps): winscard.dll (SCardEstablishContext, SCardReleaseContext,
 *                             SCardIsValidContext) + wlanapi.dll (WlanOpenHandle/WlanCloseHandle)
 *                             + dxcore.dll (DXCoreCreateAdapterFactory)
 *
 * Static imports: ONLY kernel32.dll + CRT. All rng_u32() calls explicitly sequenced.
 * Each domain seeds g_rng independently so domains are 100% isolated.
 */

#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <ole2.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uint64_t g_rng = 0x544954414E494152ULL;

static uint64_t rng_next(void)
{
    uint64_t x = g_rng;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    g_rng = x;
    return x * 0x2545F4914F6CDD1DULL;
}

static uint32_t rng_u32(uint32_t bound)
{
    return (uint32_t)(rng_next() % (uint64_t)bound);
}

static void emit(const char *key, const char *val, const char *err, const char *extra)
{
    printf("%s\t%s\t%s\t%s\n", key, val, err, extra);
}

typedef struct { const void **vtbl; } COM_OBJ;
#define VCALL(o, idx, ty) ((ty)(((COM_OBJ *)(o))->vtbl[(idx)]))
typedef ULONG (STDMETHODCALLTYPE *PFN_Release)(void *);
static void com_rel(void *o) { if (o) VCALL(o, 2, PFN_Release)(o); }

/* =========================================================================
 * DOMAIN 1: UI Automation (uiautomationcore.dll) (200 steps)
 * ========================================================================= */
static const GUID SW_CLSID_CUIAutomation =
    { 0xFF48DBA4u, 0x60EFu, 0x4201u, { 0xAA, 0x87, 0x54, 0x10, 0x3E, 0xEF, 0x59, 0x4E } };
static const GUID SW_IID_IUIAutomation =
    { 0x30CBE57Du, 0xD9D0u, 0x452Au, { 0xAB, 0x13, 0x7A, 0xC5, 0xAC, 0x48, 0x25, 0xEE } };
static const GUID SW_UIA_Name_Prop =
    { 0xC3A63976u, 0x3A2Cu, 0x4698u, { 0xA8, 0xEC, 0xA8, 0x8C, 0x3C, 0xA6, 0x9C, 0x2A } };
static const GUID SW_UIA_Button_Ctrl =
    { 0x30A68F4Au, 0xB319u, 0x4E72u, { 0x92, 0x99, 0xA7, 0xA4, 0xA4, 0x67, 0x3A, 0x5D } };
static const GUID SW_UIA_Invoke_Pat =
    { 0xD976C2FCu, 0x66EAu, 0x4A6Eu, { 0xB2, 0x8F, 0xC2, 0x4C, 0x75, 0x46, 0xAD, 0x37 } };
static const GUID SW_UIA_Unknown =
    { 0x11111111u, 0x2222u, 0x3333u, { 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB } };

static void fuzz_uia(void)
{
    g_rng = 0x55494155544F3532ULL;
    HMODULE hUia = LoadLibraryA("uiautomationcore.dll");
    HMODULE hOle = LoadLibraryA("ole32.dll");
    if (!hUia || !hOle) return;

    typedef int     (WINAPI *PFN_UiaLookupId)(int, const GUID *);
    typedef BOOL    (WINAPI *PFN_UiaListen)(void);
    typedef HRESULT (WINAPI *PFN_CoCreateInstance)(const GUID *, void *, DWORD, const GUID *, void **);

    PFN_UiaLookupId      pLookup = (PFN_UiaLookupId)GetProcAddress(hUia, "UiaLookupId");
    PFN_UiaListen        pListen = (PFN_UiaListen)GetProcAddress(hUia, "UiaClientsAreListening");
    PFN_CoCreateInstance pCCI    = (PFN_CoCreateInstance)GetProcAddress(hOle, "CoCreateInstance");
    if (!pLookup || !pListen || !pCCI) return;

    /* IUIAutomation vtable: 21=CreateTrueCondition, 22=CreateFalseCondition, 23=CreatePropertyCondition,
     * 25=CreateAndCondition, 28=CreateOrCondition, 31=CreateNotCondition */
    typedef HRESULT (STDMETHODCALLTYPE *PFN_CrTF)(void *, void **);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_CrProp)(void *, int, VARIANT, void **);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_CrBin)(void *, void *, void *, void **);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_CrNot)(void *, void *, void **);

    void *uia = NULL;
    pCCI(&SW_CLSID_CUIAutomation, NULL, 1u, &SW_IID_IUIAutomation, &uia);
    void *conds[4] = { NULL, NULL, NULL, NULL };

    static const GUID *kGuids[4] = { &SW_UIA_Name_Prop, &SW_UIA_Button_Ctrl, &SW_UIA_Invoke_Pat, &SW_UIA_Unknown };
    static const int kTypes[4] = { 0 /* Property */, 3 /* ControlType */, 1 /* Pattern */, 0 };

    for (int step = 0; step < 200; step++) {
        char k[40], val[96];
        snprintf(k, sizeof(k), "fuzz.uia.%03d", step);
        uint32_t op = rng_u32(6);

        if (op == 0) {
            uint32_t gi = rng_u32(4);
            int id = pLookup(kTypes[gi], kGuids[gi]);
            snprintf(val, sizeof(val), "lk:%u:%d", gi, id);
            emit(k, val, "0", "-");
        } else if (op == 1) {
            BOOL lst = pListen();
            snprintf(val, sizeof(val), "lst:%d", (int)lst);
            emit(k, val, "0", "-");
        } else if (op == 2 && uia) {
            /* CreateTrueCondition or CreateFalseCondition */
            uint32_t slot = rng_u32(4);
            uint32_t is_f = rng_u32(2);
            void *c = NULL;
            HRESULT hr = VCALL(uia, is_f ? 22 : 21, PFN_CrTF)(uia, &c);
            if (SUCCEEDED(hr) && c) { com_rel(conds[slot]); conds[slot] = c; }
            snprintf(val, sizeof(val), "tf:%u:%08X:%d", is_f, (unsigned)hr, c != NULL);
            emit(k, val, "0", "-");
        } else if (op == 3 && uia) {
            /* CreatePropertyCondition (ControlType = 30003) */
            uint32_t slot = rng_u32(4);
            VARIANT v;
            memset(&v, 0, sizeof(v));
            v.vt = VT_I4;
            v.lVal = 50000 + (LONG)rng_u32(20);
            void *c = NULL;
            HRESULT hr = VCALL(uia, 23, PFN_CrProp)(uia, 30003, v, &c);
            if (SUCCEEDED(hr) && c) { com_rel(conds[slot]); conds[slot] = c; }
            snprintf(val, sizeof(val), "pc:%08X:%d", (unsigned)hr, c != NULL);
            emit(k, val, "0", "-");
        } else if (op == 4 && uia) {
            /* CreateAndCondition / CreateOrCondition */
            uint32_t a = rng_u32(4), b = rng_u32(4), dst = rng_u32(4), is_or = rng_u32(2);
            if (conds[a] && conds[b]) {
                void *c = NULL;
                HRESULT hr = VCALL(uia, is_or ? 28 : 25, PFN_CrBin)(uia, conds[a], conds[b], &c);
                if (SUCCEEDED(hr) && c) { com_rel(conds[dst]); conds[dst] = c; }
                snprintf(val, sizeof(val), "bin:%u:%08X:%d", is_or, (unsigned)hr, c != NULL);
            } else {
                snprintf(val, sizeof(val), "bin:empty");
            }
            emit(k, val, "0", "-");
        } else if (uia) {
            /* CreateNotCondition */
            uint32_t a = rng_u32(4), dst = rng_u32(4);
            if (conds[a]) {
                void *c = NULL;
                HRESULT hr = VCALL(uia, 31, PFN_CrNot)(uia, conds[a], &c);
                if (SUCCEEDED(hr) && c) { com_rel(conds[dst]); conds[dst] = c; }
                snprintf(val, sizeof(val), "not:%08X:%d", (unsigned)hr, c != NULL);
            } else {
                snprintf(val, sizeof(val), "not:empty");
            }
            emit(k, val, "0", "-");
        } else {
            emit(k, "skip", "0", "-");
        }
    }

    for (int i = 0; i < 4; i++) com_rel(conds[i]);
    com_rel(uia);
}

/* =========================================================================
 * DOMAIN 2: ATL Thunks (atlthunk.dll) — Live JIT Thunk Execution (200 steps)
 * ========================================================================= */
static LRESULT CALLBACK sw_thunk_target(HWND self_as_hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    uintptr_t tag = (uintptr_t)self_as_hwnd;
    uint32_t r = (uint32_t)((tag * 31u) ^ ((uint32_t)msg * 17u) ^ ((uint32_t)wp * 13u) ^ (uint32_t)lp);
    return (LRESULT)(r & 0x7FFFFFFFu);
}

static void fuzz_atl(void)
{
    g_rng = 0x41544C54484B3532ULL;
    HMODULE hAtl = LoadLibraryA("atlthunk.dll");
    if (!hAtl) return;

    typedef void * (WINAPI *PFN_Alloc)(void);
    typedef void   (WINAPI *PFN_Init)(void *, void *, SIZE_T);
    typedef void * (WINAPI *PFN_ToCode)(void *);
    typedef void   (WINAPI *PFN_Free)(void *);
    typedef LRESULT (CALLBACK *PFN_WndProc)(HWND, UINT, WPARAM, LPARAM);

    PFN_Alloc  pAlloc  = (PFN_Alloc)GetProcAddress(hAtl, "AtlThunk_AllocateData");
    PFN_Init   pInit   = (PFN_Init)GetProcAddress(hAtl, "AtlThunk_InitData");
    PFN_ToCode pToCode = (PFN_ToCode)GetProcAddress(hAtl, "AtlThunk_DataToCode");
    PFN_Free   pFree   = (PFN_Free)GetProcAddress(hAtl, "AtlThunk_FreeData");
    if (!pAlloc || !pInit || !pToCode || !pFree) return;

    void *pool[6] = { NULL, NULL, NULL, NULL, NULL, NULL };
    SIZE_T tags[6] = { 0, 0, 0, 0, 0, 0 };

    for (int step = 0; step < 200; step++) {
        char k[40], val[96];
        snprintf(k, sizeof(k), "fuzz.atl.%03d", step);
        uint32_t op = rng_u32(4);
        uint32_t s = rng_u32(6);

        if (op == 0) {
            /* Allocate + Init thunk */
            if (!pool[s]) pool[s] = pAlloc();
            SIZE_T tag = (SIZE_T)(0x1000u + rng_u32(60000));
            if (pool[s]) {
                pInit(pool[s], (void *)(uintptr_t)sw_thunk_target, tag);
                tags[s] = tag;
            }
            snprintf(val, sizeof(val), "init:%d", pool[s] != NULL);
            emit(k, val, "0", "-");
        } else if (op == 1 || op == 2) {
            /* Execute thunk and verify exact return value */
            UINT msg = rng_u32(1000);
            WPARAM wp = rng_u32(50000);
            LPARAM lp = (LPARAM)rng_u32(50000);
            if (pool[s]) {
                PFN_WndProc fn = (PFN_WndProc)pToCode(pool[s]);
                LRESULT r = fn((HWND)(uintptr_t)0xDEADBEEFu, msg, wp, lp);
                LRESULT exp = sw_thunk_target((HWND)tags[s], msg, wp, lp);
                snprintf(val, sizeof(val), "call:%d:%08lX", (r == exp), (unsigned long)r);
            } else {
                snprintf(val, sizeof(val), "call:empty");
            }
            emit(k, val, "0", "-");
        } else {
            /* Free thunk */
            if (pool[s]) {
                pFree(pool[s]);
                pool[s] = NULL;
                tags[s] = 0;
                snprintf(val, sizeof(val), "free:1");
            } else {
                snprintf(val, sizeof(val), "free:0");
            }
            emit(k, val, "0", "-");
        }
    }

    for (int i = 0; i < 6; i++) if (pool[i]) pFree(pool[i]);
}

/* =========================================================================
 * DOMAIN 3: Video for Windows (avifil32.dll + msvfw32.dll) (200 steps)
 * ========================================================================= */
static void fuzz_vfw(void)
{
    g_rng = 0x56465733323532ULL;
    HMODULE hAvi = LoadLibraryA("avifil32.dll");
    HMODULE hVfw = LoadLibraryA("msvfw32.dll");

    typedef void   (WINAPI *PFN_AviInit)(void);
    typedef void   (WINAPI *PFN_AviExit)(void);
    typedef HANDLE (WINAPI *PFN_DDOpen)(void);
    typedef BOOL   (WINAPI *PFN_DDClose)(HANDLE);
    typedef HANDLE (WINAPI *PFN_ICOpen)(DWORD, DWORD, UINT);
    typedef LRESULT(WINAPI *PFN_ICClose)(HANDLE);

    PFN_AviInit pAInit = hAvi ? (PFN_AviInit)GetProcAddress(hAvi, "AVIFileInit") : NULL;
    PFN_AviExit pAExit = hAvi ? (PFN_AviExit)GetProcAddress(hAvi, "AVIFileExit") : NULL;
    PFN_DDOpen  pDDOp  = hVfw ? (PFN_DDOpen)GetProcAddress(hVfw, "DrawDibOpen") : NULL;
    PFN_DDClose pDDCl  = hVfw ? (PFN_DDClose)GetProcAddress(hVfw, "DrawDibClose") : NULL;
    PFN_ICOpen  pICOp  = hVfw ? (PFN_ICOpen)GetProcAddress(hVfw, "ICOpen") : NULL;
    PFN_ICClose pICCl  = hVfw ? (PFN_ICClose)GetProcAddress(hVfw, "ICClose") : NULL;

    HANDLE dds[4] = { NULL, NULL, NULL, NULL };

    for (int step = 0; step < 200; step++) {
        char k[40], val[96];
        snprintf(k, sizeof(k), "fuzz.vfw.%03d", step);
        uint32_t op = rng_u32(3);

        if (op == 0 && pAInit && pAExit) {
            pAInit();
            pAExit();
            emit(k, "avi:ok", "0", "-");
        } else if (op == 1 && pDDOp && pDDCl) {
            uint32_t s = rng_u32(4);
            if (!dds[s]) {
                dds[s] = pDDOp();
                snprintf(val, sizeof(val), "ddo:%d", dds[s] != NULL);
            } else {
                BOOL ok = pDDCl(dds[s]);
                dds[s] = NULL;
                snprintf(val, sizeof(val), "ddc:%d", (int)ok);
            }
            emit(k, val, "0", "-");
        } else if (pICOp && pICCl) {
            /* ICOpen nonexistent codec fourcc */
            DWORD fcc = 0x5A5A5A00u | (rng_u32(26) + 'A');
            HANDLE hic = pICOp(0x63646976u /* 'vidc' */, fcc, 2 /* ICMODE_DECOMPRESS */);
            if (hic) pICCl(hic);
            snprintf(val, sizeof(val), "ico:%d", hic != NULL);
            emit(k, val, "0", "-");
        } else {
            emit(k, "skip", "0", "-");
        }
    }

    if (pDDCl) for (int i = 0; i < 4; i++) if (dds[i]) pDDCl(dds[i]);
}

/* =========================================================================
 * DOMAIN 4: WLDAP32 (__cdecl) + RASAPI32 + DHCPCSVC (200 steps)
 * ========================================================================= */
static void fuzz_net3(void)
{
    g_rng = 0x4E4554333532ULL;
    HMODULE hLdap = LoadLibraryA("wldap32.dll");
    HMODULE hRas  = LoadLibraryA("rasapi32.dll");
    HMODULE hDhcp = LoadLibraryA("dhcpcsvc.dll");

    typedef void *(__cdecl *PFN_LdapInitW)(WCHAR *, ULONG);
    typedef ULONG (__cdecl *PFN_LdapSetOptW)(void *, int, const void *);
    typedef ULONG (__cdecl *PFN_LdapGetOptW)(void *, int, void *);
    typedef ULONG (__cdecl *PFN_LdapUnbind)(void *);
    typedef ULONG (__cdecl *PFN_LdapMapErr)(ULONG);
    typedef DWORD (WINAPI  *PFN_RasValW)(LPCWSTR, LPCWSTR);
    typedef DWORD (WINAPI  *PFN_RasErrW)(UINT, LPWSTR, DWORD);
    typedef DWORD (WINAPI  *PFN_DhcpInit)(LPDWORD);
    typedef void  (WINAPI  *PFN_DhcpClean)(void);

    PFN_LdapInitW   pLInit = hLdap ? (PFN_LdapInitW)GetProcAddress(hLdap, "ldap_initW") : NULL;
    PFN_LdapSetOptW pLSet  = hLdap ? (PFN_LdapSetOptW)GetProcAddress(hLdap, "ldap_set_optionW") : NULL;
    PFN_LdapGetOptW pLGet  = hLdap ? (PFN_LdapGetOptW)GetProcAddress(hLdap, "ldap_get_optionW") : NULL;
    PFN_LdapUnbind  pLUnb  = hLdap ? (PFN_LdapUnbind)GetProcAddress(hLdap, "ldap_unbind") : NULL;
    PFN_LdapMapErr  pLMap  = hLdap ? (PFN_LdapMapErr)GetProcAddress(hLdap, "LdapMapErrorToWin32") : NULL;
    PFN_RasValW     pRVal  = hRas  ? (PFN_RasValW)GetProcAddress(hRas, "RasValidateEntryNameW") : NULL;
    PFN_RasErrW     pRErr  = hRas  ? (PFN_RasErrW)GetProcAddress(hRas, "RasGetErrorStringW") : NULL;
    PFN_DhcpInit    pDInit = hDhcp ? (PFN_DhcpInit)GetProcAddress(hDhcp, "DhcpCApiInitialize") : NULL;
    PFN_DhcpClean   pDCln  = hDhcp ? (PFN_DhcpClean)GetProcAddress(hDhcp, "DhcpCApiCleanup") : NULL;

    void *ld = pLInit ? pLInit((WCHAR *)L"127.0.0.1", 389) : NULL;

    for (int step = 0; step < 200; step++) {
        char k[40], val[96];
        snprintf(k, sizeof(k), "fuzz.net3.%03d", step);
        uint32_t op = rng_u32(5);

        if (op == 0 && ld && pLSet && pLGet) {
            /* Set/Get LDAP_OPT_PROTOCOL_VERSION (0x11) or SIZELIMIT (0x03) or TIMELIMIT (0x04) */
            static const int kOpts[3] = { 0x11, 0x03, 0x04 };
            uint32_t oi = rng_u32(3);
            int sv = (oi == 0) ? (2 + (int)rng_u32(2)) : (int)(10 + rng_u32(100));
            int gv = -1;
            ULONG r1 = pLSet(ld, kOpts[oi], &sv);
            ULONG r2 = pLGet(ld, kOpts[oi], &gv);
            snprintf(val, sizeof(val), "lopt:%u:%lu:%lu:%d", oi, (unsigned long)r1, (unsigned long)r2, gv);
            emit(k, val, "0", "-");
        } else if (op == 1 && pLMap) {
            static const ULONG kErrs[6] = { 0, 1, 2, 32, 49, 81 };
            uint32_t ei = rng_u32(6);
            ULONG w = pLMap(kErrs[ei]);
            snprintf(val, sizeof(val), "lmap:%lu:%lu", (unsigned long)kErrs[ei], (unsigned long)w);
            emit(k, val, "0", "-");
        } else if (op == 2 && pRVal) {
            static const WCHAR *kNames[5] = { L"MyVPN", L"", L".bad", L"Work_Net_1", L"a\\b" };
            uint32_t ni = rng_u32(5);
            DWORD r = pRVal(NULL, kNames[ni]);
            snprintf(val, sizeof(val), "rval:%u:%lu", ni, (unsigned long)r);
            emit(k, val, "0", "-");
        } else if (op == 3 && pRErr) {
            static const UINT kREs[4] = { 600, 623, 632, 99999 };
            uint32_t ri = rng_u32(4);
            WCHAR buf[128];
            memset(buf, 0, sizeof(buf));
            DWORD r = pRErr(kREs[ri], buf, 128);
            snprintf(val, sizeof(val), "rerr:%u:%lu:%d", ri, (unsigned long)r, buf[0] != 0);
            emit(k, val, "0", "-");
        } else if (pDInit && pDCln) {
            DWORD ver = 0;
            DWORD r = pDInit(&ver);
            if (r == 0) pDCln();
            snprintf(val, sizeof(val), "dhcp:%lu:%lu", (unsigned long)r, (unsigned long)ver);
            emit(k, val, "0", "-");
        } else {
            emit(k, "skip", "0", "-");
        }
    }

    if (ld && pLUnb) pLUnb(ld);
}

/* =========================================================================
 * DOMAIN 5: WinSCard + WlanAPI + DXCore (200 steps)
 * ========================================================================= */
static const GUID SW_IID_IDXCoreAdapterFactory =
    { 0x78EE5945u, 0xC36Eu, 0x4B13u, { 0xA6, 0x69, 0x00, 0x5D, 0xD1, 0x1C, 0x0F, 0x06 } };
static const GUID SW_DXCORE_ADAPTER_ATTRIBUTE_D3D12_CORE_COMPUTE =
    { 0x248E2800u, 0xA793u, 0x4724u, { 0xAB, 0xAA, 0x23, 0xA6, 0xDE, 0x1B, 0xE0, 0x90 } };

static void fuzz_hw(void)
{
    g_rng = 0x48574150493532ULL;
    HMODULE hSc  = LoadLibraryA("winscard.dll");
    HMODULE hWl  = LoadLibraryA("wlanapi.dll");
    HMODULE hDxc = LoadLibraryA("dxcore.dll");

    typedef LONG    (WINAPI *PFN_ScEst)(DWORD, const void *, const void *, ULONG_PTR *);
    typedef LONG    (WINAPI *PFN_ScRel)(ULONG_PTR);
    typedef LONG    (WINAPI *PFN_ScVal)(ULONG_PTR);
    typedef DWORD   (WINAPI *PFN_WlOpen)(DWORD, PVOID, PDWORD, PHANDLE);
    typedef DWORD   (WINAPI *PFN_WlClose)(HANDLE, PVOID);
    typedef HRESULT (WINAPI *PFN_DxcFact)(const GUID *, void **);

    PFN_ScEst   pScEst = hSc  ? (PFN_ScEst)GetProcAddress(hSc, "SCardEstablishContext") : NULL;
    PFN_ScRel   pScRel = hSc  ? (PFN_ScRel)GetProcAddress(hSc, "SCardReleaseContext") : NULL;
    PFN_ScVal   pScVal = hSc  ? (PFN_ScVal)GetProcAddress(hSc, "SCardIsValidContext") : NULL;
    PFN_WlOpen  pWlOp  = hWl  ? (PFN_WlOpen)GetProcAddress(hWl, "WlanOpenHandle") : NULL;
    PFN_WlClose pWlCl  = hWl  ? (PFN_WlClose)GetProcAddress(hWl, "WlanCloseHandle") : NULL;
    PFN_DxcFact pDxcF  = hDxc ? (PFN_DxcFact)GetProcAddress(hDxc, "DXCoreCreateAdapterFactory") : NULL;

    typedef HRESULT (STDMETHODCALLTYPE *PFN_CrList)(void *, UINT32, const GUID *, const GUID *, void **);
    static const GUID SW_IID_IDXCoreAdapterList =
        { 0x526C7776u, 0x40E9u, 0x459Bu, { 0xB7, 0x11, 0xF3, 0x2A, 0xD7, 0x6D, 0xFC, 0x28 } };

    for (int step = 0; step < 200; step++) {
        char k[40], val[96];
        snprintf(k, sizeof(k), "fuzz.hw.%03d", step);
        uint32_t op = rng_u32(4);

        if (op == 0 && pScEst && pScVal && pScRel) {
            /* SCardEstablishContext invalid scope vs valid */
            DWORD scope = (rng_u32(2) ? 99u : 0u /* SCARD_SCOPE_USER */);
            ULONG_PTR ctx = 0;
            LONG r1 = pScEst(scope, NULL, NULL, &ctx);
            LONG r2 = (r1 == 0 && ctx) ? pScVal(ctx) : pScVal(0);
            LONG r3 = (r1 == 0 && ctx) ? pScRel(ctx) : pScRel(0);
            snprintf(val, sizeof(val), "sc:%lu:%08X:%08X:%08X", (unsigned long)scope, (unsigned)r1, (unsigned)r2, (unsigned)r3);
            emit(k, val, "0", "-");
        } else if (op == 1 && pWlOp && pWlCl) {
            /* WlanOpenHandle bad args (NULL out / NULL ver) */
            DWORD nv = 0;
            HANDLE h = NULL;
            uint32_t bad = rng_u32(2);
            DWORD r = bad ? pWlOp(2, NULL, NULL, &h) : pWlOp(2, NULL, &nv, NULL);
            if (r == 0 && h) pWlCl(h, NULL);
            snprintf(val, sizeof(val), "wl:%u:%lu", bad, (unsigned long)r);
            emit(k, val, "0", "-");
        } else if (op == 2 && pDxcF) {
            /* DXCoreCreateAdapterFactory + CreateAdapterList */
            void *fac = NULL, *lst = NULL;
            HRESULT h1 = pDxcF(&SW_IID_IDXCoreAdapterFactory, &fac);
            HRESULT h2 = (SUCCEEDED(h1) && fac) ?
                VCALL(fac, 3, PFN_CrList)(fac, 1, &SW_DXCORE_ADAPTER_ATTRIBUTE_D3D12_CORE_COMPUTE, &SW_IID_IDXCoreAdapterList, &lst) : E_FAIL;
            int nn = (lst != NULL);
            com_rel(lst);
            com_rel(fac);
            snprintf(val, sizeof(val), "dxc:%08X:%08X:%d", (unsigned)h1, (unsigned)h2, nn);
            emit(k, val, "0", "-");
        } else if (pDxcF) {
            /* DXCoreCreateAdapterFactory bad IID -> E_NOINTERFACE */
            static const GUID kBad = { 0xCAFEBABEu, 1, 2, { 3, 4, 5, 6, 7, 8, 9, 10 } };
            void *fac = NULL;
            HRESULT hr = pDxcF(&kBad, &fac);
            com_rel(fac);
            snprintf(val, sizeof(val), "dxc_bad:%08X", (unsigned)hr);
            emit(k, val, "0", "-");
        } else {
            emit(k, "skip", "0", "-");
        }
    }
}

int main(void)
{
    HMODULE hOle = LoadLibraryA("ole32.dll");
    if (hOle) {
        typedef HRESULT (WINAPI *PFN_CoInitEx)(void *, DWORD);
        PFN_CoInitEx pCI = (PFN_CoInitEx)GetProcAddress(hOle, "CoInitializeEx");
        if (pCI) pCI(NULL, 2 /* COINIT_APARTMENTTHREADED */);
    }

    printf("# sweep52_oracle: 5 stateful core library fuzzers x 200 steps = 1000 transitions\n");
    fuzz_uia();
    fuzz_atl();
    fuzz_vfw();
    fuzz_net3();
    fuzz_hw();

    if (hOle) {
        typedef void (WINAPI *PFN_CoUninit)(void);
        PFN_CoUninit pCU = (PFN_CoUninit)GetProcAddress(hOle, "CoUninitialize");
        if (pCU) pCU();
    }
    return 0;
}
