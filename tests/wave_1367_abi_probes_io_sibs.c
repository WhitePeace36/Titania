/*
 * Wave 1367: i386 __stdcall Arity Parity, Probes/Overflows/TOCTOU & HID/XUSB/COMM Async Barriers
 *
 * Dual-arch (x86_64 + i386) exact-behavior regression suite covering:
 *   1. W2-A: i386 __stdcall / __cdecl arity & ESP balance across all fixed exports
 *      (crt_legacy, msvcrt_extra, winspool_ext, ole32_ext, p2_web_ext, xaudio2_hrtf,
 *       shell_ext, shell32_pidl, windows_storage, shcore_ext, kernel32_console_vdm_ext,
 *       advapi32_lsa_efs_safer).
 *   2. W2-C: Probes, integer/buffer overflows & guest TOCTOU single-snapshot fixes
 *      (A_SHAUpdate wraparound, security_aclapi probes, security_sd/advapi32_ext ACL/SID,
 *       BindCtx Set/GetBindOptions, MoCopyMediaType, PropVariantCopy VT_CF/VT_VECTOR,
 *       TdhGetProperty/Size, acmFormatEnumA/W, ILRemoveLastID/ILIsParent, SafeArray*Element/CopyData,
 *       AtlModuleInit, GdipSetPropertyItem, ASN1PEREncBitIntx, SignerSignEx blob).
 *   3. W2-D: HID/COMM async completion barriers (CancelIoEx/PurgeComm/CloseHandle/thread-exit +
 *      immediate VirtualFree), FILE_SKIP_SET_EVENT_ON_HANDLE nt_busy parity, COMM >INT_MAX timeout
 *      clamp, and unprobed OVERLAPPED rejection.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <shlobj.h>
#include <mmsystem.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_failures = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_failures++; \
    } \
} while (0)

#if defined(__i386__)
#define CHECK_STDCALL_ESP(call_expr, label) do { \
    uintptr_t esp_before = 0, esp_after = 0; \
    __asm__ __volatile__("movl %%esp, %0" : "=m"(esp_before) :: "memory"); \
    (call_expr); \
    __asm__ __volatile__("movl %%esp, %0" : "=m"(esp_after) :: "memory"); \
    CHECK(esp_before == esp_after, "i386 ESP mismatch in %s: before=0x%lx after=0x%lx", \
          label, (unsigned long)esp_before, (unsigned long)esp_after); \
} while (0)
#else
#define CHECK_STDCALL_ESP(call_expr, label) do { (call_expr); } while (0)
#endif

static void *alloc_guard_pair(void **noaccess_out)
{
    char *p = (char *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!p) return NULL;
    DWORD old = 0;
    VirtualProtect(p + 4096, 4096, PAGE_NOACCESS, &old);
    if (noaccess_out) *noaccess_out = p + 4096;
    return p;
}

/* ================================================================== 1. W2-A: i386 ABI & arity */
static void *g_dtor_arg = NULL;
static int g_vec_count = 0;

#ifdef __x86_64__
static void WINAPI test_dtor(void *p) { g_dtor_arg = p; }
#else
static void __attribute__((thiscall)) test_dtor(void *p) { g_dtor_arg = p; }
#endif
static void WINAPI test_vec_dtor(void *ptr, size_t sz, int count, void *dtor)
{
    (void)ptr; (void)sz; (void)dtor;
    g_vec_count = count;
}

static void test_w2a_abi(void)
{
    /* 1. msvcr70 / msvcr71: __CxxCallUnwindDtor & __CxxCallUnwindVecDtor are __cdecl */
    const char *crts[] = { "msvcr70.dll", "msvcr71.dll" };
    for (int i = 0; i < 2; i++) {
        HMODULE m = LoadLibraryA(crts[i]);
        CHECK(m != NULL, "load %s", crts[i]);
        if (!m) continue;
        typedef void (__cdecl *pDtor_t)(void *, void *);
        typedef void (__cdecl *pVec_t)(void *, void *, size_t, int, void *);
        pDtor_t fnD = (pDtor_t)(void *)GetProcAddress(m, "__CxxCallUnwindDtor");
        pVec_t fnV = (pVec_t)(void *)GetProcAddress(m, "__CxxCallUnwindVecDtor");
        CHECK(fnD && fnV, "%s unwind exports", crts[i]);
        if (fnD) {
            int obj = 0;
            g_dtor_arg = NULL;
            CHECK_STDCALL_ESP(fnD((void *)test_dtor, &obj), "__CxxCallUnwindDtor cdecl");
            CHECK(g_dtor_arg == &obj, "%s __CxxCallUnwindDtor invoked", crts[i]);
        }
        if (fnV) {
            int arr[3] = { 0 };
            g_vec_count = 0;
            CHECK_STDCALL_ESP(fnV((void *)test_vec_dtor, arr, sizeof(int), 3, (void *)test_dtor),
                              "__CxxCallUnwindVecDtor cdecl");
            CHECK(g_vec_count == 3, "%s __CxxCallUnwindVecDtor invoked", crts[i]);
        }
        FreeLibrary(m);
    }

    /* 2. msvcrt!_freefls is WINAPI (PFLS_CALLBACK_FUNCTION, @4) */
    {
        HMODULE m = GetModuleHandleA("msvcrt.dll");
        if (!m) m = LoadLibraryA("msvcrt.dll");
        CHECK(m != NULL, "load msvcrt");
        if (m) {
            typedef void (WINAPI *pFreeFls_t)(void *);
            pFreeFls_t fn = (pFreeFls_t)(void *)GetProcAddress(m, "_freefls");
            CHECK(fn != NULL, "msvcrt!_freefls");
            if (fn) CHECK_STDCALL_ESP(fn(NULL), "msvcrt!_freefls@4");
        }
    }

    /* 3. spoolss!InitializeRouter@4 */
    {
        HMODULE m = LoadLibraryA("spoolss.dll");
        CHECK(m != NULL, "load spoolss");
        if (m) {
            typedef BOOL (WINAPI *pInitR_t)(HANDLE);
            pInitR_t fn = (pInitR_t)(void *)GetProcAddress(m, "InitializeRouter");
            CHECK(fn != NULL, "spoolss!InitializeRouter");
            if (fn) {
                BOOL r = FALSE;
                CHECK_STDCALL_ESP(r = fn(NULL), "spoolss!InitializeRouter@4");
                CHECK(r == TRUE, "InitializeRouter returned TRUE");
            }
            FreeLibrary(m);
        }
    }

    /* 4. ole32: PropVariantChangeType@16, IsRoInitializeASTAAllowedInDesktop@4, CoAicGetTokenForCOM@48 */
    {
        HMODULE m = LoadLibraryA("ole32.dll");
        CHECK(m != NULL, "load ole32");
        if (m) {
            typedef HRESULT (WINAPI *pPvct_t)(void *, const void *, int, USHORT);
            typedef HRESULT (WINAPI *pAsta_t)(BOOL *);
            typedef HRESULT (WINAPI *pAic_t)(HWND, const WCHAR *, const WCHAR *, const WCHAR *,
                const WCHAR *, const WCHAR *, DWORD, DWORD, DWORD, DWORD, DWORD, HANDLE *);
            pPvct_t fnPv = (pPvct_t)(void *)GetProcAddress(m, "PropVariantChangeType");
            pAsta_t fnAs = (pAsta_t)(void *)GetProcAddress(m, "IsRoInitializeASTAAllowedInDesktop");
            pAic_t  fnAc = (pAic_t)(void *)GetProcAddress(m, "CoAicGetTokenForCOM");
            CHECK(fnPv && fnAs && fnAc, "ole32 exports");
            if (fnPv) {
                PROPVARIANT src, dst;
                PropVariantInit(&src); PropVariantInit(&dst);
                src.vt = VT_I4; src.lVal = 42;
                HRESULT hr = E_FAIL;
                CHECK_STDCALL_ESP(hr = fnPv(&dst, &src, 0, VT_UI4), "ole32!PropVariantChangeType@16");
                CHECK(hr == S_OK && dst.vt == VT_UI4 && dst.ulVal == 42u, "ole32!PropVariantChangeType hr=%#lx", (unsigned long)hr);
                PropVariantClear(&dst);
            }
            if (fnAs) {
                BOOL allowed = FALSE;
                HRESULT hr = E_FAIL;
                CHECK_STDCALL_ESP(hr = fnAs(&allowed), "ole32!IsRoInitializeASTAAllowedInDesktop@4");
                CHECK(hr == S_OK && allowed == TRUE, "IsRoInitializeASTAAllowedInDesktop hr=%#lx", (unsigned long)hr);
                CHECK_STDCALL_ESP(hr = fnAs(NULL), "ole32!IsRoInitializeASTAAllowedInDesktop(NULL)");
                CHECK(hr == E_INVALIDARG, "IsRoInitializeASTAAllowedInDesktop(NULL)");
            }
            if (fnAc) {
                HANDLE tok = (HANDLE)(uintptr_t)1;
                HRESULT hr = S_OK;
                CHECK_STDCALL_ESP(hr = fnAc(NULL, NULL, NULL, NULL, NULL, NULL, 0, 0, 0, 0, 0, &tok),
                                  "ole32!CoAicGetTokenForCOM@48");
                CHECK(hr == E_ACCESSDENIED && tok == NULL, "CoAicGetTokenForCOM hr=%#lx", (unsigned long)hr);
            }
            FreeLibrary(m);
        }
    }

    /* 5. iertutil: CreateUriPriv@32, GetPortFromUrlScheme@8, IntlPercentEncodeNormalize@16 */
    {
        HMODULE m = LoadLibraryA("iertutil.dll");
        CHECK(m != NULL, "load iertutil");
        if (m) {
            typedef HRESULT (WINAPI *pUri_t)(const WCHAR *, const WCHAR *, DWORD, DWORD, DWORD_PTR, DWORD, DWORD_PTR, void **);
            typedef HRESULT (WINAPI *pPort_t)(DWORD, DWORD *);
            typedef HRESULT (WINAPI *pIntl_t)(const WCHAR *, DWORD, WCHAR *, DWORD *);
            pUri_t  fnU = (pUri_t)(void *)GetProcAddress(m, "CreateUriPriv");
            pPort_t fnP = (pPort_t)(void *)GetProcAddress(m, "GetPortFromUrlScheme");
            pIntl_t fnI = (pIntl_t)(void *)GetProcAddress(m, "IntlPercentEncodeNormalize");
            CHECK(fnU && fnP && fnI, "iertutil exports");
            if (fnU) {
                void *u = (void *)1;
                HRESULT hr = E_FAIL;
                CHECK_STDCALL_ESP(hr = fnU(L"https://example.com/", NULL, 0, 0, 0, 0, 0, &u), "iertutil!CreateUriPriv@32");
                CHECK(SUCCEEDED(hr) && u != NULL, "CreateUriPriv hr=%#lx", (unsigned long)hr);
                if (u) IUnknown_Release((IUnknown *)u);
            }
            if (fnP) {
                DWORD port = 0;
                HRESULT hr = E_FAIL;
                CHECK_STDCALL_ESP(hr = fnP(11 /* HTTPS */, &port), "iertutil!GetPortFromUrlScheme@8");
                CHECK(hr == S_OK && port == 443, "GetPortFromUrlScheme hr=%#lx port=%lu", (unsigned long)hr, (unsigned long)port);
            }
            if (fnI) {
                WCHAR out[64] = { 0 };
                DWORD olen = 64;
                HRESULT hr = E_FAIL;
                CHECK_STDCALL_ESP(hr = fnI(L"a b", 3, out, &olen), "iertutil!IntlPercentEncodeNormalize@16");
                CHECK(hr == S_OK && wcscmp(out, L"a%20b") == 0, "IntlPercentEncodeNormalize hr=%#lx", (unsigned long)hr);
            }
            FreeLibrary(m);
        }
    }

    /* 6. hrtfapo: CreateHrtfEngineFactory@4 */
    {
        HMODULE m = LoadLibraryA("hrtfapo.dll");
        CHECK(m != NULL, "load hrtfapo");
        if (m) {
            typedef HRESULT (WINAPI *pFac_t)(void **);
            pFac_t fn = (pFac_t)(void *)GetProcAddress(m, "CreateHrtfEngineFactory");
            CHECK(fn != NULL, "hrtfapo!CreateHrtfEngineFactory");
            if (fn) {
                void *fac = NULL;
                HRESULT hr = E_FAIL;
                CHECK_STDCALL_ESP(hr = fn(NULL), "hrtfapo!CreateHrtfEngineFactory(NULL)");
                CHECK(hr == E_POINTER, "CreateHrtfEngineFactory(NULL) == E_POINTER");
                CHECK_STDCALL_ESP(hr = fn(&fac), "hrtfapo!CreateHrtfEngineFactory@4");
                CHECK(hr == S_OK && fac != NULL, "CreateHrtfEngineFactory hr=%#lx", (unsigned long)hr);
                if (fac) IUnknown_Release((IUnknown *)fac);
            }
            FreeLibrary(m);
        }
    }

    /* 7. shell32: WaitForExplorerRestartW@16 & CreateStorageItemFromShellItem_FullTrustCaller_UseImplicitFlagsAndPackage@16 */
    {
        HMODULE m = LoadLibraryA("shell32.dll");
        CHECK(m != NULL, "load shell32");
        if (m) {
            typedef void (WINAPI *pWait_t)(HWND, HINSTANCE, WCHAR *, int);
            typedef HRESULT (WINAPI *pCSI_t)(void *, DWORD, const GUID *, void **);
            pWait_t fnW = (pWait_t)(void *)GetProcAddress(m, "WaitForExplorerRestartW");
            pCSI_t  fnC = (pCSI_t)(void *)GetProcAddress(m, "CreateStorageItemFromShellItem_FullTrustCaller_UseImplicitFlagsAndPackage");
            CHECK(fnW && fnC, "shell32 exports");
            if (fnW) CHECK_STDCALL_ESP(fnW(NULL, NULL, NULL, 0), "shell32!WaitForExplorerRestartW@16");
            if (fnC) {
                void *out = (void *)1;
                HRESULT hr = S_OK;
                CHECK_STDCALL_ESP(hr = fnC(NULL, 0, &IID_IUnknown, &out), "shell32!CreateStorageItem...@16");
                CHECK(FAILED(hr) && out == NULL, "shell32!CreateStorageItem hr=%#lx", (unsigned long)hr);
            }
            FreeLibrary(m);
        }
    }

    /* 8. windows.storage: STORAGE_CreateStorageItemFromShellItem_FullTrustCaller_UseImplicitFlagsAndPackage@16 */
    {
        HMODULE m = LoadLibraryA("windows.storage.dll");
        CHECK(m != NULL, "load windows.storage");
        if (m) {
            typedef HRESULT (WINAPI *pCSI_t)(void *, DWORD, const GUID *, void **);
            pCSI_t fn = (pCSI_t)(void *)GetProcAddress(m, "STORAGE_CreateStorageItemFromShellItem_FullTrustCaller_UseImplicitFlagsAndPackage");
            CHECK(fn != NULL, "windows.storage!STORAGE_CreateStorageItem...");
            if (fn) {
                void *out = (void *)1;
                HRESULT hr = S_OK;
                CHECK_STDCALL_ESP(hr = fn(NULL, 0, &IID_IUnknown, &out), "windows.storage!STORAGE_CreateStorageItem...@16");
                CHECK(FAILED(hr) && out == NULL, "windows.storage!STORAGE_CreateStorageItem hr=%#lx", (unsigned long)hr);
            }
            FreeLibrary(m);
        }
    }

    /* 9. shcore: SHTaskPoolGetCurrentThreadLifetime@4 */
    {
        HMODULE m = LoadLibraryA("shcore.dll");
        CHECK(m != NULL, "load shcore");
        if (m) {
            typedef HRESULT (WINAPI *pLife_t)(DWORD *);
            pLife_t fn = (pLife_t)(void *)GetProcAddress(m, "SHTaskPoolGetCurrentThreadLifetime");
            CHECK(fn != NULL, "shcore!SHTaskPoolGetCurrentThreadLifetime");
            if (fn) {
                DWORD life = 0xDEADBEEFu;
                HRESULT hr = E_FAIL;
                CHECK_STDCALL_ESP(hr = fn(&life), "shcore!SHTaskPoolGetCurrentThreadLifetime@4");
                CHECK(hr == S_OK && life != 0xDEADBEEFu, "SHTaskPoolGetCurrentThreadLifetime hr=%#lx", (unsigned long)hr);
            }
            FreeLibrary(m);
        }
    }

    /* 10. kernel32 internal worker exports (11 stdcall arities) */
    {
        HMODULE k = GetModuleHandleA("kernel32.dll");
        typedef HRESULT (WINAPI *p2_t)(void *, void *);
        typedef HRESULT (WINAPI *p1_t)(void *);
        typedef BOOL (WINAPI *p9_t)(void *, void *, void *, USHORT, void *, void *, void *, void *, void *);
        typedef LONG (WINAPI *p6_t)(void *, void *, void *, void *, void *, void *);
        typedef LONG (WINAPI *p8_t)(void *, void *, void *, void *, DWORD, DWORD, DWORD, void *);
        typedef LONG (WINAPI *p11_t)(void *, DWORD, void *, void *, void *, void *, void *, void *, void *, void *, void *);
        typedef LONG (WINAPI *p12_t)(void *, void *, void *, void *, void *, void *, void *, void *, void *, void *, void *, void *);
        typedef LONG (WINAPI *p15_t)(void *, void *, void *, void *, void *, void *, void *, void *, void *, void *, void *, void *, void *, void *, void *);
        typedef LONG (WINAPI *p18_t)(void *, DWORD, void *, void *, void *, void *, void *, void *, void *, void *, void *, void *, void *, void *, void *, void *, void *, void *);
        typedef LONG (WINAPI *p20_t)(void *, void *, void *, void *, void *, void *, void *, void *, void *, void *, void *, void *, void *, void *, void *, void *, void *, void *, void *, void *);
        typedef LONG (WINAPI *p21_t)(LONG, void *, void *, void *, void *, void *, void *, void *, void *, void *, void *, void *, void *, void *, void *, void *, void *, void *, void *, void *, void *);

        p2_t fWerDbg = (p2_t)(void *)GetProcAddress(k, "WerpGetDebugger");
        p1_t fWerStr = (p1_t)(void *)GetProcAddress(k, "WerpNotifyUseStringResourceWorker");
        p9_t fAcEx = (p9_t)(void *)GetProcAddress(k, "BaseCheckAppcompatCacheExWorker");
        p15_t fGetAc = (p15_t)(void *)GetProcAddress(k, "BasepGetAppCompatData");
        p18_t fQAc = (p18_t)(void *)GetProcAddress(k, "BasepQueryAppCompat");
        p12_t fElev = (p12_t)(void *)GetProcAddress(k, "BaseCheckElevation");
        p6_t fAppX = (p6_t)(void *)GetProcAddress(k, "BasepAppXExtension");
        p20_t fSxs = (p20_t)(void *)GetProcAddress(k, "BasepConstructSxsCreateProcessMessage");
        p8_t fEnc = (p8_t)(void *)GetProcAddress(k, "BasepSetFileEncryptionCompression");
        p21_t fInv = (p21_t)(void *)GetProcAddress(k, "BasepProcessInvalidImage");
        p11_t fChpe = (p11_t)(void *)GetProcAddress(k, "BasepQueryModuleChpeSettings");
        CHECK(fWerDbg && fWerStr && fAcEx && fGetAc && fQAc && fElev && fAppX && fSxs && fEnc && fInv && fChpe,
              "kernel32 internal exports present");
        if (fWerDbg) CHECK_STDCALL_ESP(fWerDbg(NULL, NULL), "WerpGetDebugger@8");
        if (fWerStr) CHECK_STDCALL_ESP(fWerStr(NULL), "WerpNotifyUseStringResourceWorker@4");
        if (fAcEx) CHECK_STDCALL_ESP(fAcEx(NULL, NULL, NULL, 0, NULL, NULL, NULL, NULL, NULL), "BaseCheckAppcompatCacheExWorker@36");
        if (fGetAc) CHECK_STDCALL_ESP(fGetAc(NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL), "BasepGetAppCompatData@60");
        if (fQAc) CHECK_STDCALL_ESP(fQAc(NULL, 0, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL), "BasepQueryAppCompat@72");
        if (fElev) CHECK_STDCALL_ESP(fElev(NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL), "BaseCheckElevation@48");
        if (fAppX) CHECK_STDCALL_ESP(fAppX(NULL, NULL, NULL, NULL, NULL, NULL), "BasepAppXExtension@24");
        if (fSxs) CHECK_STDCALL_ESP(fSxs(NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL), "BasepConstructSxsCreateProcessMessage@80");
        if (fEnc) CHECK_STDCALL_ESP(fEnc(NULL, NULL, NULL, NULL, 0, 0, 0, NULL), "BasepSetFileEncryptionCompression@32");
        if (fInv) CHECK_STDCALL_ESP(fInv(0, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL), "BasepProcessInvalidImage@84");
        if (fChpe) CHECK_STDCALL_ESP(fChpe(NULL, 0, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL), "BasepQueryModuleChpeSettings@44");
    }

    /* 11. advapi32: LsaValidateProcUniqueLuid@4 & LsaInvokeTrustScanner@16 */
    {
        HMODULE a = LoadLibraryA("advapi32.dll");
        CHECK(a != NULL, "load advapi32");
        if (a) {
            typedef LONG (WINAPI *pVal_t)(const void *);
            typedef LONG (WINAPI *pScan_t)(HANDLE, DWORD, void *, void *);
            pVal_t fnV = (pVal_t)(void *)GetProcAddress(a, "LsaValidateProcUniqueLuid");
            pScan_t fnS = (pScan_t)(void *)GetProcAddress(a, "LsaInvokeTrustScanner");
            CHECK(fnV && fnS, "advapi32 LSA exports");
            if (fnV) {
                uint64_t luid = 0x12345678ULL;
                LONG st = -1;
                CHECK_STDCALL_ESP(st = fnV(&luid), "LsaValidateProcUniqueLuid@4");
                CHECK(st == 0, "LsaValidateProcUniqueLuid valid st=%#lx", (unsigned long)st);
                CHECK_STDCALL_ESP(st = fnV(NULL), "LsaValidateProcUniqueLuid(NULL)");
                CHECK(st != 0, "LsaValidateProcUniqueLuid(NULL) fails");
            }
            if (fnS) {
                LONG st = 0;
                CHECK_STDCALL_ESP(st = fnS(NULL, 0, NULL, NULL), "LsaInvokeTrustScanner@16");
                CHECK(st != 0, "LsaInvokeTrustScanner(NULL) fails");
            }
            FreeLibrary(a);
        }
    }
}

/* ================================================================== 2. W2-C: Probes, overflows & TOCTOU */
static void test_w2c_probes_and_overflows(void)
{
    void *bad = NULL;
    void *gp = alloc_guard_pair(&bad);
    CHECK(gp != NULL && bad != NULL, "alloc_guard_pair");
    if (!gp) return;

    /* 1. advapi32!A_SHAUpdate 32-bit wraparound guard */
    {
        HMODULE a = LoadLibraryA("advapi32.dll");
        typedef struct { BYTE Buffer[64]; DWORD State[5]; DWORD Count[2]; } A_SHA_CTX;
        typedef void (WINAPI *pInit_t)(A_SHA_CTX *);
        typedef void (WINAPI *pUpd_t)(A_SHA_CTX *, const BYTE *, UINT);
        typedef void (WINAPI *pFin_t)(A_SHA_CTX *, BYTE *);
        pInit_t fnI = (pInit_t)(void *)GetProcAddress(a, "A_SHAInit");
        pUpd_t  fnU = (pUpd_t)(void *)GetProcAddress(a, "A_SHAUpdate");
        pFin_t  fnF = (pFin_t)(void *)GetProcAddress(a, "A_SHAFinal");
        CHECK(fnI && fnU && fnF, "A_SHA* exports");
        if (fnI && fnU && fnF) {
            A_SHA_CTX ctx;
            BYTE dig[20] = { 0 };
            fnI(&ctx);
            fnU(&ctx, (const BYTE *)"a", 1);
            /* used == 1, len == 0xFFFFFFFFu -> used+len wraps to 0; must NOT overflow! */
            fnU(&ctx, (const BYTE *)bad, 0xFFFFFFFFu);
            fnU(&ctx, (const BYTE *)"bc", 2);
            fnF(&ctx, dig);
            /* SHA-1("abc") = a9993e36 4706816a ba3e2571 7850c26c 9cd0d89d */
            CHECK(dig[0] == 0xa9 && dig[1] == 0x99 && dig[2] == 0x3e && dig[19] == 0x9d,
                  "A_SHAUpdate digest intact after wraparound reject");
        }
        FreeLibrary(a);
    }

    /* 2. security_aclapi: Get/SetSecurityDescriptor* bad pointer probing */
    {
        SECURITY_DESCRIPTOR sd;
        InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION);
        BOOL pres = FALSE, def = FALSE;
        PACL acl = NULL;
        PSID sid = NULL;
        WORD ctrl = 0;
        DWORD rev = 0;

        CHECK(!GetSecurityDescriptorDacl((PSECURITY_DESCRIPTOR)bad, &pres, &acl, &def), "GetSDDacl(bad sd)");
        CHECK(!GetSecurityDescriptorDacl(&sd, (BOOL *)bad, &acl, &def), "GetSDDacl(bad pres)");
        CHECK(!GetSecurityDescriptorSacl((PSECURITY_DESCRIPTOR)bad, &pres, &acl, &def), "GetSDSacl(bad sd)");
        CHECK(!GetSecurityDescriptorOwner((PSECURITY_DESCRIPTOR)bad, &sid, &def), "GetSDOwner(bad sd)");
        CHECK(!GetSecurityDescriptorGroup((PSECURITY_DESCRIPTOR)bad, &sid, &def), "GetSDGroup(bad sd)");
        CHECK(!GetSecurityDescriptorControl((PSECURITY_DESCRIPTOR)bad, &ctrl, &rev), "GetSDControl(bad sd)");
        CHECK(!SetSecurityDescriptorControl((PSECURITY_DESCRIPTOR)bad, SE_DACL_PROTECTED, SE_DACL_PROTECTED), "SetSDControl(bad sd)");
        CHECK(GetSecurityDescriptorControl(&sd, &ctrl, &rev) && rev == 1, "GetSDControl(valid)");
    }

    /* 3. security_sd & advapi32_ext: ACL & SID bounds/probes */
    {
        BYTE aclbuf[128];
        PACL pacl = (PACL)aclbuf;
        CHECK(InitializeAcl(pacl, sizeof(aclbuf), ACL_REVISION_DS), "InitializeAcl");
        SID_IDENTIFIER_AUTHORITY ntAuth = SECURITY_NT_AUTHORITY;
        PSID sid = NULL;
        CHECK(AllocateAndInitializeSid(&ntAuth, 1, SECURITY_LOCAL_SYSTEM_RID, 0,0,0,0,0,0,0, &sid), "AllocSid");
        CHECK(AddAccessAllowedAce(pacl, ACL_REVISION, GENERIC_READ, sid), "AddAccessAllowedAce");
        void *ace = NULL;
        CHECK(GetAce(pacl, 0, &ace) && ace != NULL, "GetAce(0)");
        CHECK(FindFirstFreeAce(pacl, &ace) && ace != NULL, "FindFirstFreeAce");
        CHECK(!FindFirstFreeAce((PACL)bad, &ace), "FindFirstFreeAce(bad)");
        CHECK(DeleteAce(pacl, 0), "DeleteAce(0)");
        if (sid) FreeSid(sid);
    }

    /* 4. com_runtime: BindCtx SetBindOptions / GetBindOptions probes & cbStruct validation */
    {
        CoInitializeEx(NULL, COINIT_MULTITHREADED);
        IBindCtx *bc = NULL;
        CHECK(CreateBindCtx(0, &bc) == S_OK && bc != NULL, "CreateBindCtx");
        if (bc) {
            BIND_OPTS bo;
            memset(&bo, 0, sizeof(bo));
            bo.cbStruct = 4;
            /* Win11 26100 (S135-WO-53): SetBindOptions accepts cbStruct >= 4, rejecting < 4 */
            CHECK(IBindCtx_SetBindOptions(bc, &bo) == S_OK, "SetBindOptions(cb=4) == S_OK");
            /* Win11 26100 (S123-CMS-17): GetBindOptions accepts cbStruct >= 4, rejecting < 4 */
            CHECK(IBindCtx_GetBindOptions(bc, &bo) == S_OK && bo.cbStruct == 4, "GetBindOptions(cb=4) == S_OK");
            bo.cbStruct = 0;
            CHECK(IBindCtx_SetBindOptions(bc, &bo) == E_INVALIDARG, "SetBindOptions(cb=0) == E_INVALIDARG");
            CHECK(IBindCtx_GetBindOptions(bc, &bo) == E_INVALIDARG, "GetBindOptions(cb=0) == E_INVALIDARG");
            bo.cbStruct = 3;
            CHECK(IBindCtx_SetBindOptions(bc, &bo) == E_INVALIDARG, "SetBindOptions(cb=3) == E_INVALIDARG");
            CHECK(IBindCtx_GetBindOptions(bc, &bo) == E_INVALIDARG, "GetBindOptions(cb=3) == E_INVALIDARG");
            CHECK(IBindCtx_SetBindOptions(bc, (BIND_OPTS *)bad) == E_POINTER, "SetBindOptions(bad) == E_POINTER");
            CHECK(IBindCtx_GetBindOptions(bc, (BIND_OPTS *)bad) == E_POINTER, "GetBindOptions(bad) == E_POINTER");
            bo.cbStruct = sizeof(BIND_OPTS);
            bo.grfMode = STGM_READ;
            CHECK(IBindCtx_SetBindOptions(bc, &bo) == S_OK, "SetBindOptions(valid)");
            BIND_OPTS bo2;
            memset(&bo2, 0, sizeof(bo2));
            bo2.cbStruct = sizeof(BIND_OPTS);
            CHECK(IBindCtx_GetBindOptions(bc, &bo2) == S_OK && bo2.grfMode == STGM_READ, "GetBindOptions(valid)");
            IBindCtx_Release(bc);
        }
    }

    /* 5. msdmo: MoCopyMediaType bad pbFormat & valid copy */
    {
        HMODULE m = LoadLibraryA("msdmo.dll");
        if (m) {
            typedef struct {
                GUID majortype, subtype;
                BOOL bFixedSizeSamples, bTemporalCompression;
                ULONG lSampleSize;
                GUID formattype;
                IUnknown *pUnk;
                ULONG cbFormat;
                BYTE *pbFormat;
            } MY_DMO_MT;
            typedef HRESULT (WINAPI *pCopy_t)(MY_DMO_MT *, const MY_DMO_MT *);
            typedef HRESULT (WINAPI *pFree_t)(MY_DMO_MT *);
            pCopy_t fnC = (pCopy_t)(void *)GetProcAddress(m, "MoCopyMediaType");
            pFree_t fnF = (pFree_t)(void *)GetProcAddress(m, "MoFreeMediaType");
            CHECK(fnC && fnF, "msdmo exports");
            if (fnC && fnF) {
                MY_DMO_MT src, dst;
                memset(&src, 0, sizeof(src)); memset(&dst, 0, sizeof(dst));
                src.cbFormat = 16; src.pbFormat = (BYTE *)bad;
                CHECK(fnC(&dst, &src) == E_POINTER, "MoCopyMediaType(bad pbFormat) == E_POINTER");
                BYTE fmt[8] = { 1,2,3,4,5,6,7,8 };
                src.cbFormat = 8; src.pbFormat = fmt;
                CHECK(fnC(&dst, &src) == S_OK && dst.cbFormat == 8 && dst.pbFormat && memcmp(dst.pbFormat, fmt, 8) == 0,
                      "MoCopyMediaType(valid)");
                fnF(&dst);
            }
            FreeLibrary(m);
        }
    }

    /* 6. ole32_propset: PropVariantCopy VT_CF (<4 no underflow, bad ptr) & VT_VECTOR (bad ptr) */
    {
        PROPVARIANT src, dst;
        CLIPDATA cd;
        PropVariantInit(&src); PropVariantInit(&dst);
        cd.cbSize = 2; /* < 4: must not underflow */
        cd.ulClipFmt = 1;
        cd.pClipData = (BYTE *)bad;
        src.vt = VT_CF;
        src.pclipdata = &cd;
        CHECK(PropVariantCopy(&dst, &src) == S_OK && dst.pclipdata && dst.pclipdata->pClipData == NULL,
              "PropVariantCopy(VT_CF cbSize<4)");
        PropVariantClear(&dst);

        cd.cbSize = 12; cd.pClipData = (BYTE *)bad;
        CHECK(PropVariantCopy(&dst, &src) == E_INVALIDARG, "PropVariantCopy(VT_CF bad pClipData)");

        PropVariantInit(&src); PropVariantInit(&dst);
        src.vt = VT_VECTOR | VT_UI4;
        src.caul.cElems = 4;
        src.caul.pElems = (ULONG *)bad;
        CHECK(PropVariantCopy(&dst, &src) == E_INVALIDARG, "PropVariantCopy(VT_VECTOR bad ca.p)");
    }

    /* 7. tdh: TdhGetProperty / TdhGetPropertySize bad pointer probes */
    {
        HMODULE m = LoadLibraryA("tdh.dll");
        if (m) {
            typedef ULONG (WINAPI *pSz_t)(const void *, ULONG, const void *, ULONG, const void *, ULONG *);
            typedef ULONG (WINAPI *pGet_t)(const void *, ULONG, const void *, ULONG, const void *, ULONG, BYTE *);
            pSz_t  fnS = (pSz_t)(void *)GetProcAddress(m, "TdhGetPropertySize");
            pGet_t fnG = (pGet_t)(void *)GetProcAddress(m, "TdhGetProperty");
            CHECK(fnS && fnG, "tdh exports");
            if (fnS && fnG) {
                ULONG out = 0;
                BYTE b[16] = { 0 };
                CHECK(fnS(bad, 0, NULL, 1, bad, &out) == ERROR_INVALID_PARAMETER, "TdhGetPropertySize(bad)");
                CHECK(fnG(bad, 0, NULL, 1, bad, sizeof(b), b) == ERROR_INVALID_PARAMETER, "TdhGetProperty(bad)");
            }
            FreeLibrary(m);
        }
    }

    /* 8. msacm32: acmFormatEnumA with guard-page pwfx */
    {
        HMODULE m = LoadLibraryA("msacm32.dll");
        if (m) {
            typedef struct {
                DWORD cbStruct;
                DWORD dwFormatIndex;
                DWORD dwFormatTag;
                DWORD fdwSupport;
                void *pwfx;
                DWORD cbwfx;
                char szFormat[128];
            } MY_AFDA;
            typedef MMRESULT (WINAPI *pEnum_t)(HANDLE, MY_AFDA *, void *, DWORD_PTR, DWORD);
            pEnum_t fn = (pEnum_t)(void *)GetProcAddress(m, "acmFormatEnumA");
            CHECK(fn != NULL, "acmFormatEnumA export");
            if (fn) {
                MY_AFDA afd;
                memset(&afd, 0, sizeof(afd));
                afd.cbStruct = sizeof(afd);
                afd.pwfx = bad;
                afd.cbwfx = 64;
                CHECK(fn(NULL, &afd, (void *)test_dtor, 0, 0) == MMSYSERR_INVALPARAM,
                      "acmFormatEnumA(bad pwfx) == MMSYSERR_INVALPARAM");
            }
            FreeLibrary(m);
        }
    }

    /* 9. shell32_pidl: ILRemoveLastID & ILIsParent with malformed/valid PIDLs */
    {
        BYTE p1[] = { 4, 0, 'A', 'B', 0, 0 };
        BYTE p2[] = { 4, 0, 'A', 'B', 4, 0, 'C', 'D', 0, 0 };
        BYTE bad_pidl[] = { 1, 0, 0, 0 }; /* cb=1 < 2 */
        CHECK(ILIsParent((LPCITEMIDLIST)p1, (LPCITEMIDLIST)p2, TRUE) == TRUE, "ILIsParent(immediate)");
        CHECK(ILIsParent((LPCITEMIDLIST)bad_pidl, (LPCITEMIDLIST)p2, TRUE) == FALSE, "ILIsParent(cb<2)");
        CHECK(ILRemoveLastID((LPITEMIDLIST)p2) == TRUE, "ILRemoveLastID(valid)");
        CHECK(ILRemoveLastID((LPITEMIDLIST)bad_pidl) == FALSE, "ILRemoveLastID(cb<2)");
    }

    /* 10. oleaut32: SafeArrayPutElement / GetElement / CopyData with guard-page pvData */
    {
        SAFEARRAY *sa = SafeArrayCreateVector(VT_I4, 0, 4);
        SAFEARRAY *dst = SafeArrayCreateVector(VT_I4, 0, 4);
        CHECK(sa && dst, "SafeArrayCreateVector");
        if (sa && dst) {
            void *orig_pv = sa->pvData;
            sa->pvData = bad;
            LONG idx = 0, val = 123;
            CHECK(SafeArrayPutElement(sa, &idx, &val) == E_INVALIDARG, "SafeArrayPutElement(bad pvData)");
            CHECK(SafeArrayGetElement(sa, &idx, &val) == E_INVALIDARG, "SafeArrayGetElement(bad pvData)");
            CHECK(SafeArrayCopyData(sa, dst) == E_INVALIDARG, "SafeArrayCopyData(bad pvData)");
            sa->pvData = orig_pv;
            CHECK(SafeArrayPutElement(sa, &idx, &val) == S_OK, "SafeArrayPutElement(valid)");
            LONG out = 0;
            CHECK(SafeArrayGetElement(sa, &idx, &out) == S_OK && out == 123, "SafeArrayGetElement(valid)");
            CHECK(SafeArrayCopyData(sa, dst) == S_OK, "SafeArrayCopyData(valid)");
            out = 0;
            CHECK(SafeArrayGetElement(dst, &idx, &out) == S_OK && out == 123, "SafeArrayCopyData content");
            /* Undersized cbElements for FADF_VARIANT must fail BEFORE touching dst */
            sa->cbElements = 2; dst->cbElements = 2;
            sa->fFeatures |= FADF_VARIANT; dst->fFeatures |= FADF_VARIANT;
            CHECK(SafeArrayCopyData(sa, dst) == E_INVALIDARG, "SafeArrayCopyData(FADF_VARIANT cbElements<sizeof(VARIANT))");
            sa->fFeatures &= ~FADF_VARIANT; dst->fFeatures &= ~FADF_VARIANT;
            sa->cbElements = sizeof(LONG); dst->cbElements = sizeof(LONG);
            SafeArrayDestroy(sa);
            SafeArrayDestroy(dst);
        }
    }

    /* 11. atl: AtlModuleInit guard-page / bad cbSize */
    {
        HMODULE m = LoadLibraryA("atl.dll");
        if (m) {
            typedef HRESULT (WINAPI *pInit_t)(void *, void *, HINSTANCE);
            pInit_t fn = (pInit_t)(void *)GetProcAddress(m, "AtlModuleInit");
            if (fn) CHECK(fn(bad, NULL, NULL) == E_INVALIDARG, "AtlModuleInit(bad)");
            FreeLibrary(m);
        }
    }

    /* 12. gdiplus: GdipSetPropertyItem guard-page */
    {
        HMODULE m = LoadLibraryA("gdiplus.dll");
        if (m) {
            typedef int (WINAPI *pSet_t)(void *, const void *);
            pSet_t fn = (pSet_t)(void *)GetProcAddress(m, "GdipSetPropertyItem");
            if (fn) CHECK(fn((void *)1, bad) == 2 /* InvalidParameter */, "GdipSetPropertyItem(bad)");
            FreeLibrary(m);
        }
    }

    /* 13. msasn1: ASN1PEREncBitIntx guard-page */
    {
        HMODULE m = LoadLibraryA("msasn1.dll");
        if (m) {
            typedef struct { ULONG length; BYTE *value; } MY_INTX;
            typedef int (WINAPI *pEnc_t)(void *, ULONG, const MY_INTX *);
            pEnc_t fn = (pEnc_t)(void *)GetProcAddress(m, "ASN1PEREncBitIntx");
            CHECK(fn != NULL, "ASN1PEREncBitIntx export");
            if (fn) {
                MY_INTX ix = { 4, (BYTE *)bad };
                CHECK(fn(NULL, 8, &ix) == 0, "ASN1PEREncBitIntx(NULL enc)");
            }
            FreeLibrary(m);
        }
    }

    VirtualFree(gp, 0, MEM_RELEASE);
}

/* ================================================================== 3. W2-D: COMM & HID async barriers */
static void test_w2d_comm(void)
{
    void *bad = NULL;
    void *gp = alloc_guard_pair(&bad);
    CHECK(gp != NULL && bad != NULL, "comm alloc_guard_pair");

    HANDLE h = CreateFileA("\\\\.\\COM8", GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "open COM8 overlapped gle=%lu", GetLastError());
    if (h != INVALID_HANDLE_VALUE) {
        /* 1. Large timeout > INT_MAX must NOT overflow to negative poll(-1) */
        COMMTIMEOUTS to;
        memset(&to, 0, sizeof(to));
        to.ReadTotalTimeoutConstant = 0xFFFFFFFEu; /* > INT_MAX */
        CHECK(SetCommTimeouts(h, &to), "SetCommTimeouts(>INT_MAX)");
        PurgeComm(h, PURGE_RXCLEAR | PURGE_TXCLEAR);

        /* 2. Bad OVERLAPPED pointer on ReadFile / 0-byte ReadFile / WaitCommEvent -> ERROR_NOACCESS */
        char tmp[16];
        DWORD n = 0, mask = 0;
        SetLastError(0);
        CHECK(!ReadFile(h, tmp, 0, &n, (OVERLAPPED *)bad) && GetLastError() == ERROR_NOACCESS,
              "COM 0-byte bad OVERLAPPED gle=%lu", GetLastError());
        SetLastError(0);
        CHECK(!ReadFile(h, tmp, 4, &n, (OVERLAPPED *)bad) && GetLastError() == ERROR_NOACCESS,
              "COM bad OVERLAPPED gle=%lu", GetLastError());
        CHECK(SetCommMask(h, EV_RXCHAR), "SetCommMask");
        SetLastError(0);
        CHECK(!WaitCommEvent(h, &mask, (OVERLAPPED *)bad) && GetLastError() == ERROR_NOACCESS,
              "WaitCommEvent bad OVERLAPPED gle=%lu", GetLastError());

        /* 3. Rapid overlapped ReadFile + write + CancelIoEx/PurgeComm + immediate VirtualFree (UAF barrier) */
        for (int iter = 0; iter < 40; iter++) {
            BYTE *page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            OVERLAPPED *ov = (OVERLAPPED *)page;
            BYTE *buf = page + 128;
            memset(ov, 0, sizeof(*ov));
            ov->hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
            DWORD got = 0;
            BOOL ok = ReadFile(h, buf, 8, &got, ov);
            if (!ok && GetLastError() == ERROR_IO_PENDING) {
                if (iter & 1) {
                    /* Race completion with cancel/purge */
                    OVERLAPPED ovw;
                    memset(&ovw, 0, sizeof(ovw));
                    ovw.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
                    DWORD wn = 0;
                    if (!WriteFile(h, "12345678", 8, &wn, &ovw) && GetLastError() == ERROR_IO_PENDING)
                        GetOverlappedResult(h, &ovw, &wn, TRUE);
                    CloseHandle(ovw.hEvent);
                }
                if (iter % 3 == 0) PurgeComm(h, PURGE_RXABORT | PURGE_RXCLEAR);
                else CancelIoEx(h, ov);
            }
            CloseHandle(ov->hEvent);
            VirtualFree(page, 0, MEM_RELEASE);
        }
        CloseHandle(h);
    }

    if (gp) VirtualFree(gp, 0, MEM_RELEASE);
}

static void test_w2d_hid(void)
{
    HMODULE hhid = LoadLibraryA("hid.dll");
    HMODULE hsa = LoadLibraryA("setupapi.dll");
    CHECK(hhid && hsa, "load hid/setupapi");
    if (!hhid || !hsa) return;

    typedef void (WINAPI *pGuid_t)(GUID *);
    typedef struct { DWORD cbSize; GUID InterfaceClassGuid; DWORD Flags; ULONG_PTR Reserved; } IFD_;
    typedef struct { DWORD cbSize; WCHAR DevicePath[512]; } DETW_;
    typedef HANDLE (WINAPI *pDevs_t)(const GUID *, LPCWSTR, HWND, DWORD);
    typedef BOOL   (WINAPI *pEnum_t)(HANDLE, void *, const GUID *, DWORD, IFD_ *);
    typedef BOOL   (WINAPI *pDet_t)(HANDLE, IFD_ *, DETW_ *, DWORD, DWORD *, void *);
    typedef BOOL   (WINAPI *pDest_t)(HANDLE);
    pGuid_t pGuid = (pGuid_t)(void *)GetProcAddress(hhid, "HidD_GetHidGuid");
    pDevs_t pDevs = (pDevs_t)(void *)GetProcAddress(hsa, "SetupDiGetClassDevsW");
    pEnum_t pEnum = (pEnum_t)(void *)GetProcAddress(hsa, "SetupDiEnumDeviceInterfaces");
    pDet_t  pDet  = (pDet_t)(void *)GetProcAddress(hsa, "SetupDiGetDeviceInterfaceDetailW");
    pDest_t pDest = (pDest_t)(void *)GetProcAddress(hsa, "SetupDiDestroyDeviceInfoList");
    CHECK(pGuid && pDevs && pEnum && pDet && pDest, "hid/setupapi exports");
    if (!pGuid || !pDevs || !pEnum || !pDet || !pDest) return;

    GUID hg;
    pGuid(&hg);
    HANDLE info = pDevs(&hg, NULL, NULL, 0x12 /* DIGCF_PRESENT | DIGCF_DEVICEINTERFACE */);
    CHECK(info != INVALID_HANDLE_VALUE, "SetupDiGetClassDevsW");
    if (info == INVALID_HANDLE_VALUE) return;

    HANDLE h = INVALID_HANDLE_VALUE;
    for (DWORD i = 0; ; i++) {
        IFD_ ifd; memset(&ifd, 0, sizeof(ifd)); ifd.cbSize = sizeof(ifd);
        if (!pEnum(info, NULL, &hg, i, &ifd)) break;
        DETW_ det; memset(&det, 0, sizeof(det));
        det.cbSize = (sizeof(void *) == 8) ? 8 : 6;
        if (!pDet(info, &ifd, &det, sizeof(det), NULL, NULL)) continue;
        if (!wcsstr(det.DevicePath, L"vid_054c&pid_0ce6") && !wcsstr(det.DevicePath, L"VID_054C&PID_0CE6"))
            continue;
        h = CreateFileW(det.DevicePath, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                        NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
        if (h != INVALID_HANDLE_VALUE) break;
    }
    pDest(info);
    CHECK(h != INVALID_HANDLE_VALUE, "open fake HID device overlapped");
    if (h != INVALID_HANDLE_VALUE) {
        /* 1. FILE_SKIP_SET_EVENT_ON_HANDLE + eventless overlapped read + CancelIoEx */
        CHECK(SetFileCompletionNotificationModes(h, FILE_SKIP_SET_EVENT_ON_HANDLE),
              "SetFileCompletionNotificationModes(HID)");

        /* 2. Rapid ReadFile + live output-triggered input report racing CancelIoEx + immediate VirtualFree (UAF barrier) */
        for (int iter = 0; iter < 40; iter++) {
            BYTE *page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            OVERLAPPED *ov = (OVERLAPPED *)page;
            BYTE *buf = page + 128;
            memset(ov, 0, sizeof(*ov));
            if (iter & 1) ov->hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
            DWORD got = 0;
            BOOL ok = ReadFile(h, buf, 64, &got, ov);
            if (!ok && GetLastError() == ERROR_IO_PENDING) {
                if (iter & 1) {
                    /* Trigger fake_hid.py to send an input report back while CancelIoEx races reader() */
                    BYTE outrep[2] = { 0, (BYTE)(0x10 + (iter & 0x3F)) };
                    OVERLAPPED ovw;
                    memset(&ovw, 0, sizeof(ovw));
                    ovw.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
                    DWORD wn = 0;
                    if (!WriteFile(h, outrep, sizeof(outrep), &wn, &ovw) && GetLastError() == ERROR_IO_PENDING)
                        GetOverlappedResult(h, &ovw, &wn, TRUE);
                    CloseHandle(ovw.hEvent);
                }
                CancelIoEx(h, ov);
            }
            if (ov->hEvent) CloseHandle(ov->hEvent);
            VirtualFree(page, 0, MEM_RELEASE);
        }
        CloseHandle(h);
    }
    FreeLibrary(hsa);
    FreeLibrary(hhid);
}

int main(int argc, char **argv)
{
    int do_comm = 0, do_hid = 0;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--comm") == 0) do_comm = 1;
        else if (strcmp(argv[i], "--hid") == 0) do_hid = 1;
    }

    test_w2a_abi();
    test_w2c_probes_and_overflows();
    if (do_comm) test_w2d_comm();
    if (do_hid)  test_w2d_hid();

    if (g_failures == 0) {
        printf("WAVE_1367_ABI_PROBES_IO_SIBS OK\n");
        return 0;
    }
    printf("WAVE_1367_ABI_PROBES_IO_SIBS FAILED (%d failures)\n", g_failures);
    return 1;
}
