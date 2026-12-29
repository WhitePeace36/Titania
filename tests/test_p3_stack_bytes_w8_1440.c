/* Regression test for Wave 8 i386 __stdcall stack-pop arity parity across 11 exports in 7 files:
 * - src/shell32_menu.cpp: SHELL32_CDrivesContextMenu_Create (@20), SHELL32_CLocationContextMenu_Create (@16),
 *   SHELL32_CreateFileFolderContextMenu (@20), SHELL32_SendToMenu_VerifyTargetedCommand (@16)
 * - src/crypt32_ext.cpp: I_PFXHMAC (@40)
 * - src/dwmapi_ext.cpp: dwmapi #112 DwmpSetGraphicsStreamTransformHint (@4)
 * - src/ole32_ext.cpp: WriteStorageProperties (@16)
 * - src/shlwapi_ui.cpp: shlwapi #266 SHRestrictionLookup (@24)
 * - src/shreg.cpp: shlwapi #344 SHRegGetCLSIDKeyW (@24)
 * - src/ordinals_win26100.cpp: shell32 #200 (@4), shell32 #206 (@4)
 * Prints TEST_P3_STACK_BYTES_W8_1440 OK. */
#define COBJMACROS
#include <windows.h>
#include <objidl.h>
#include <propidl.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "abi32.h"

static int g_fails = 0, g_checks = 0;
#define CHECK(c, ...) do { g_checks++; if (!(c)) { printf("FAIL %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); g_fails++; } } while (0)

static jmp_buf g_av_jb;
static volatile int g_av_armed = 0;
static volatile DWORD g_av_code = 0;

static LONG WINAPI av_veh(EXCEPTION_POINTERS *ep)
{
    if (g_av_armed && ep->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION) {
        g_av_armed = 0;
        g_av_code = ep->ExceptionRecord->ExceptionCode;
        longjmp(g_av_jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

#ifdef __i386__
static void check_esp(const char *label, const void *fn, const unsigned *args, int n, unsigned *out_eax)
{
    unsigned eax = 0;
    int drift = abi32_esp_drift(fn, args, n, 0, &eax);
    CHECK(drift == 0, "%s: i386 ESP drift %d (expected 0 for @%d)", label, drift, n * 4);
    if (out_eax) *out_eax = eax;
}
#endif

static const GUID kIID_IUnknown_t = { 0x00000000u, 0x0000u, 0x0000u, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kFmtSummary_t  = { 0xF29F85E0u, 0x4FF9u, 0x1068u, { 0xAB,0x91,0x08,0x00,0x2B,0x27,0xB3,0xD9 } };
static const GUID kClsidW8_t     = { 0x778899AAu, 0x1440u, 0x4B88u, { 0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88 } };

struct policy_row_t { DWORD policy; const WCHAR *app, *key; };

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    PVOID veh = AddVectoredExceptionHandler(1, av_veh);

    HMODULE hShell32 = LoadLibraryA("shell32.dll");
    HMODULE hCrypt32 = LoadLibraryA("crypt32.dll");
    HMODULE hDwmapi  = LoadLibraryA("dwmapi.dll");
    HMODULE hOle32   = LoadLibraryA("ole32.dll");
    HMODULE hShlwapi = LoadLibraryA("shlwapi.dll");
    CHECK(hShell32 && hCrypt32 && hDwmapi && hOle32 && hShlwapi, "LoadLibrary core DLLs");
    if (!hShell32 || !hCrypt32 || !hDwmapi || !hOle32 || !hShlwapi) return 1;

    HRESULT (WINAPI *pCoInit)(void *, DWORD) = (void *)GetProcAddress(hOle32, "CoInitializeEx");
    void (WINAPI *pCoUninit)(void) = (void *)GetProcAddress(hOle32, "CoUninitialize");
    if (pCoInit) pCoInit(NULL, 2 /* COINIT_APARTMENTTHREADED */);

    /* 1-4. src/shell32_menu.cpp */
    {
        HRESULT (WINAPI *pDrives)(HWND, ULONG_PTR, ULONG_PTR, const GUID *, void **) =
            (void *)GetProcAddress(hShell32, "SHELL32_CDrivesContextMenu_Create");
        HRESULT (WINAPI *pLoc)(HWND, ULONG_PTR, const GUID *, void **) =
            (void *)GetProcAddress(hShell32, "SHELL32_CLocationContextMenu_Create");
        HRESULT (WINAPI *pFileFolder)(HWND, ULONG_PTR, ULONG_PTR, const GUID *, void **) =
            (void *)GetProcAddress(hShell32, "SHELL32_CreateFileFolderContextMenu");
        HRESULT (WINAPI *pVerify)(void *, void *, const WCHAR *, ULONG_PTR) =
            (void *)GetProcAddress(hShell32, "SHELL32_SendToMenu_VerifyTargetedCommand");
        CHECK(pDrives && pLoc && pFileFolder && pVerify, "shell32_menu exports present");

        if (pDrives) {
            void *pv = NULL;
            CHECK(pDrives(NULL, 0, 0, NULL, NULL) == E_POINTER, "CDrivesContextMenu_Create(NULL) == E_POINTER");
            CHECK(SUCCEEDED(pDrives(NULL, 0, 0, &kIID_IUnknown_t, &pv)) && pv != NULL, "CDrivesContextMenu_Create valid");
            if (pv) IUnknown_Release((IUnknown *)pv);
#ifdef __i386__
            unsigned a0[5] = { 0, 0, 0, 0, 0 }, eax = 0;
            check_esp("SHELL32_CDrivesContextMenu_Create(null)", (const void *)pDrives, a0, 5, &eax);
            CHECK((HRESULT)eax == E_POINTER, "CDrivesContextMenu_Create i386 E_POINTER");
            pv = NULL;
            unsigned a1[5] = { 0, 0, 0, (unsigned)(uintptr_t)&kIID_IUnknown_t, (unsigned)(uintptr_t)&pv };
            check_esp("SHELL32_CDrivesContextMenu_Create(ok)", (const void *)pDrives, a1, 5, &eax);
            CHECK(SUCCEEDED((HRESULT)eax) && pv != NULL, "CDrivesContextMenu_Create i386 ok");
            if (pv) IUnknown_Release((IUnknown *)pv);
#endif
        }
        if (pLoc) {
            void *pv = NULL;
            CHECK(pLoc(NULL, 0, NULL, NULL) == E_POINTER, "CLocationContextMenu_Create(NULL) == E_POINTER");
            CHECK(SUCCEEDED(pLoc(NULL, 0, &kIID_IUnknown_t, &pv)) && pv != NULL, "CLocationContextMenu_Create valid");
            if (pv) IUnknown_Release((IUnknown *)pv);
#ifdef __i386__
            unsigned a0[4] = { 0, 0, 0, 0 }, eax = 0;
            check_esp("SHELL32_CLocationContextMenu_Create(null)", (const void *)pLoc, a0, 4, &eax);
            CHECK((HRESULT)eax == E_POINTER, "CLocationContextMenu_Create i386 E_POINTER");
            pv = NULL;
            unsigned a1[4] = { 0, 0, (unsigned)(uintptr_t)&kIID_IUnknown_t, (unsigned)(uintptr_t)&pv };
            check_esp("SHELL32_CLocationContextMenu_Create(ok)", (const void *)pLoc, a1, 4, &eax);
            CHECK(SUCCEEDED((HRESULT)eax) && pv != NULL, "CLocationContextMenu_Create i386 ok");
            if (pv) IUnknown_Release((IUnknown *)pv);
#endif
        }
        if (pFileFolder) {
            void *pv = NULL;
            CHECK(pFileFolder(NULL, 0, 0, NULL, NULL) == E_POINTER, "CreateFileFolderContextMenu(NULL) == E_POINTER");
            CHECK(SUCCEEDED(pFileFolder(NULL, 0, 0, &kIID_IUnknown_t, &pv)) && pv != NULL, "CreateFileFolderContextMenu valid");
            if (pv) IUnknown_Release((IUnknown *)pv);
#ifdef __i386__
            unsigned a0[5] = { 0, 0, 0, 0, 0 }, eax = 0;
            check_esp("SHELL32_CreateFileFolderContextMenu(null)", (const void *)pFileFolder, a0, 5, &eax);
            CHECK((HRESULT)eax == E_POINTER, "CreateFileFolderContextMenu i386 E_POINTER");
#endif
        }
        if (pVerify) {
            CHECK(pVerify(NULL, NULL, NULL, 0) == E_INVALIDARG, "SendToMenu_VerifyTargetedCommand(NULL) == E_INVALIDARG");
            CHECK(pVerify((void *)1, (void *)1, NULL, 0) == E_NOTIMPL, "SendToMenu_VerifyTargetedCommand(nonnull) == E_NOTIMPL");
#ifdef __i386__
            unsigned a0[4] = { 0, 0, 0, 0 }, eax = 0;
            check_esp("SHELL32_SendToMenu_VerifyTargetedCommand(null)", (const void *)pVerify, a0, 4, &eax);
            CHECK((HRESULT)eax == E_INVALIDARG, "SendToMenu_VerifyTargetedCommand i386 E_INVALIDARG");
            unsigned a1[4] = { 1, 1, 0, 0 };
            check_esp("SHELL32_SendToMenu_VerifyTargetedCommand(nonnull)", (const void *)pVerify, a1, 4, &eax);
            CHECK((HRESULT)eax == E_NOTIMPL, "SendToMenu_VerifyTargetedCommand i386 E_NOTIMPL");
#endif
        }
    }

    /* 5. src/crypt32_ext.cpp: I_PFXHMAC (@40, 10 args) */
    {
        BOOL (WINAPI *pHmac)(const BYTE *, DWORD, const BYTE *, DWORD, BYTE *, DWORD *,
                             ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR) =
            (void *)GetProcAddress(hCrypt32, "I_PFXHMAC");
        CHECK(pHmac != NULL, "crypt32!I_PFXHMAC present");
        if (pHmac) {
            CHECK(!pHmac(NULL, 0, NULL, 0, NULL, NULL, 0, 0, 0, 0), "I_PFXHMAC(NULL) fails");
            BYTE key[4] = { 1, 2, 3, 4 }, data[4] = { 5, 6, 7, 8 }, mac[20] = { 0 };
            DWORD mlen = sizeof(mac);
            CHECK(pHmac(key, sizeof(key), data, sizeof(data), mac, &mlen, 0, 0, 0, 0) && mlen == 20, "I_PFXHMAC computes 20-byte MAC");
#ifdef __i386__
            unsigned a0[10] = { 0 }, eax = 0;
            check_esp("crypt32!I_PFXHMAC(null)", (const void *)pHmac, a0, 10, &eax);
            CHECK(eax == 0, "I_PFXHMAC i386 null -> FALSE");
            mlen = sizeof(mac);
            unsigned a1[10] = { (unsigned)(uintptr_t)key, sizeof(key), (unsigned)(uintptr_t)data, sizeof(data),
                                (unsigned)(uintptr_t)mac, (unsigned)(uintptr_t)&mlen, 0, 0, 0, 0 };
            check_esp("crypt32!I_PFXHMAC(ok)", (const void *)pHmac, a1, 10, &eax);
            CHECK(eax == 1 && mlen == 20, "I_PFXHMAC i386 ok");
#endif
        }
    }

    /* 6. src/dwmapi_ext.cpp: dwmapi #112 (@4, 1 arg) */
    {
        HRESULT (WINAPI *pDwm112)(ULONG_PTR) = (void *)GetProcAddress(hDwmapi, MAKEINTRESOURCEA(112));
        CHECK(pDwm112 != NULL, "dwmapi #112 present");
        if (pDwm112) {
            CHECK(pDwm112(0) == (HRESULT)0x80263001u, "dwmapi #112(0) == DWM_E_COMPOSITIONDISABLED");
            CHECK(pDwm112(1) == (HRESULT)0x80263001u, "dwmapi #112(1) == DWM_E_COMPOSITIONDISABLED");
#ifdef __i386__
            unsigned a0[1] = { 0 }, eax = 0;
            check_esp("dwmapi!#112", (const void *)pDwm112, a0, 1, &eax);
            CHECK((HRESULT)eax == (HRESULT)0x80263001u, "dwmapi #112 i386 ret");
#endif
        }
    }

    /* 7. src/ole32_ext.cpp: WriteStorageProperties (@16, 4 args) */
    {
        HRESULT (WINAPI *pWProps)(IStorage *, ULONG, const PROPSPEC *, const PROPVARIANT *) =
            (void *)GetProcAddress(hOle32, "WriteStorageProperties");
        HRESULT (WINAPI *pRProps)(IStorage *, const GUID *, DWORD, ULONG, const PROPSPEC *, PROPVARIANT *) =
            (void *)GetProcAddress(hOle32, "ReadStorageProperties");
        HRESULT (WINAPI *pCreateLB)(HGLOBAL, BOOL, ILockBytes **) =
            (void *)GetProcAddress(hOle32, "CreateILockBytesOnHGlobal");
        HRESULT (WINAPI *pCreateDoc)(ILockBytes *, DWORD, DWORD, IStorage **) =
            (void *)GetProcAddress(hOle32, "StgCreateDocfileOnILockBytes");
        HRESULT (WINAPI *pPvClear)(PROPVARIANT *) = (void *)GetProcAddress(hOle32, "PropVariantClear");
        CHECK(pWProps && pRProps && pCreateLB && pCreateDoc, "ole32 exports present");
        if (pWProps && pRProps && pCreateLB && pCreateDoc) {
            g_av_code = 0;
            if (setjmp(g_av_jb) == 0) {
                g_av_armed = 1;
                (void)pWProps(NULL, 0, NULL, NULL);
                g_av_armed = 0;
            }
            CHECK(g_av_code == EXCEPTION_ACCESS_VIOLATION, "WriteStorageProperties(NULL) raises AV");

            ILockBytes *lb = NULL;
            IStorage *stg = NULL;
            if (SUCCEEDED(pCreateLB(NULL, TRUE, &lb)) && lb) {
                if (SUCCEEDED(pCreateDoc(lb, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &stg)) && stg) {
                    CHECK(pWProps(stg, 1, NULL, NULL) == E_INVALIDARG, "WriteStorageProperties(bad array) == E_INVALIDARG");
                    PROPSPEC spec;
                    spec.ulKind = PRSPEC_PROPID;
                    spec.propid = 2;
                    PROPVARIANT wv, rv;
                    memset(&wv, 0, sizeof(wv));
                    memset(&rv, 0, sizeof(rv));
                    wv.vt = VT_UI4;
                    wv.ulVal = 0x1440CAFEu;
                    CHECK(SUCCEEDED(pWProps(stg, 1, &spec, &wv)), "WriteStorageProperties write ok");
                    CHECK(SUCCEEDED(pRProps(stg, &kFmtSummary_t, 0, 1, &spec, &rv)) && rv.vt == VT_UI4 && rv.ulVal == 0x1440CAFEu,
                          "WriteStorageProperties round-trip via FMTID_SummaryInformation");
                    if (pPvClear) pPvClear(&rv);
#ifdef __i386__
                    unsigned a0[4] = { (unsigned)(uintptr_t)stg, 0, 0, 0 }, eax = 0;
                    check_esp("ole32!WriteStorageProperties(0)", (const void *)pWProps, a0, 4, &eax);
                    CHECK(SUCCEEDED((HRESULT)eax), "WriteStorageProperties i386 0 props ok");
                    unsigned a1[4] = { (unsigned)(uintptr_t)stg, 1, 0, 0 };
                    check_esp("ole32!WriteStorageProperties(invalid)", (const void *)pWProps, a1, 4, &eax);
                    CHECK((HRESULT)eax == E_INVALIDARG, "WriteStorageProperties i386 invalid -> E_INVALIDARG");
#endif
                    IStorage_Release(stg);
                }
                ILockBytes_Release(lb);
            }
        }
    }

    /* 8. src/shlwapi_ui.cpp: shlwapi #266 SHRestrictionLookup (@24, 6 args) */
    {
        DWORD (WINAPI *pRL)(DWORD, const WCHAR *, const struct policy_row_t *, DWORD *, ULONG_PTR, ULONG_PTR) =
            (void *)GetProcAddress(hShlwapi, MAKEINTRESOURCEA(266));
        CHECK(pRL != NULL, "shlwapi #266 present");
        if (pRL) {
            struct policy_row_t tbl[2] = { { 0x40001440u, L"W8App", L"W8Val" }, { 0, NULL, NULL } };
            DWORD cache[2] = { 42u, ~0u };
            CHECK(pRL(1, NULL, NULL, NULL, 0, 0) == 0, "shlwapi #266(NULL) == 0");
            CHECK(pRL(0x40001440u, NULL, tbl, cache, 0, 0) == 42u, "shlwapi #266 cached hit == 42");
#ifdef __i386__
            unsigned a0[6] = { 1, 0, 0, 0, 0, 0 }, eax = 0;
            check_esp("shlwapi!#266(null)", (const void *)pRL, a0, 6, &eax);
            CHECK(eax == 0, "shlwapi #266 i386 null -> 0");
            unsigned a1[6] = { 0x40001440u, 0, (unsigned)(uintptr_t)tbl, (unsigned)(uintptr_t)cache, 0, 0 };
            check_esp("shlwapi!#266(hit)", (const void *)pRL, a1, 6, &eax);
            CHECK(eax == 42u, "shlwapi #266 i386 hit -> 42");
#endif
        }
    }

    /* 9. src/shreg.cpp: shlwapi #344 SHRegGetCLSIDKeyW (@24, 6 args) */
    {
        LONG (WINAPI *pClsidW)(const GUID *, const WCHAR *, BOOL, BOOL, REGSAM, HKEY *) =
            (void *)GetProcAddress(hShlwapi, MAKEINTRESOURCEA(344));
        CHECK(pClsidW != NULL, "shlwapi #344 present");
        if (pClsidW) {
            HKEY hk = NULL;
            CHECK(pClsidW(NULL, NULL, TRUE, FALSE, KEY_READ, NULL) == ERROR_INVALID_PARAMETER, "shlwapi #344(NULL) == 87");
            CHECK(pClsidW(&kClsidW8_t, L"W8Sub", TRUE, TRUE, KEY_ALL_ACCESS, &hk) == ERROR_SUCCESS && hk != NULL,
                  "shlwapi #344 create key ok");
            if (hk) RegCloseKey(hk);
#ifdef __i386__
            unsigned a0[6] = { 0, 0, 1, 0, KEY_READ, 0 }, eax = 0;
            check_esp("shlwapi!#344(null)", (const void *)pClsidW, a0, 6, &eax);
            CHECK(eax == ERROR_INVALID_PARAMETER, "shlwapi #344 i386 null -> 87");
            hk = NULL;
            unsigned a1[6] = { (unsigned)(uintptr_t)&kClsidW8_t, (unsigned)(uintptr_t)L"W8Sub", 1, 0, KEY_READ, (unsigned)(uintptr_t)&hk };
            check_esp("shlwapi!#344(open)", (const void *)pClsidW, a1, 6, &eax);
            CHECK(eax == ERROR_SUCCESS && hk != NULL, "shlwapi #344 i386 open ok");
            if (hk) RegCloseKey(hk);
#endif
            RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\CLSID\\{778899AA-1440-4B88-1122-334455667788}");
            RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\CLSID\\{778899AA-1440-4B88-1122-334455667788}");
        }
    }

    /* 10-11. src/ordinals_win26100.cpp: shell32 #200 (@4) and #206 (@4) */
    {
        HANDLE (WINAPI *p200)(void *) = (void *)GetProcAddress(hShell32, MAKEINTRESOURCEA(200));
        BOOL (WINAPI *p206)(ULONG_PTR) = (void *)GetProcAddress(hShell32, MAKEINTRESOURCEA(206));
        CHECK(p200 && p206, "shell32 #200 and #206 present");
        if (p200) {
            CHECK(p200(NULL) == NULL, "shell32 #200(NULL) == NULL");
#ifdef __i386__
            unsigned a0[1] = { 0 }, eax = 0;
            check_esp("shell32!#200", (const void *)p200, a0, 1, &eax);
            CHECK(eax == 0, "shell32 #200 i386 -> 0");
#endif
        }
        if (p206) {
            CHECK(!p206(0), "shell32 #206(0) == FALSE");
#ifdef __i386__
            unsigned a0[1] = { 0 }, eax = 0;
            check_esp("shell32!#206", (const void *)p206, a0, 1, &eax);
            CHECK(eax == 0, "shell32 #206 i386 -> 0");
#endif
        }
    }

    if (pCoUninit) pCoUninit();
    if (veh) RemoveVectoredExceptionHandler(veh);
    printf("checks=%d fails=%d\n", g_checks, g_fails);
    if (!g_fails) printf("TEST_P3_STACK_BYTES_W8_1440 OK\n");
    return g_fails != 0;
}
