/*
 * Regression test for Bug Hunt 53 P2 Wave (H53-PRF-08, H53-UNI-04, H53-AV-06):
 *   - H53-AV-06: >4096-char guest strings across activeds, apphelp, bcrypt,
 *                crypt32, iphlpapi, kernel32 DelayLoadFailureHook, mf, shell32 #211
 *   - H53-UNI-04: dynamic tt_getline_str paths in ntdll, wininet, wmi
 *   - H53-PRF-08: WINAPI dispatcher ABI parity in bcryptprimitives/crypto,
 *                 gdi32 GdiConvert*, kernelbase AppPolicy*, netapi32, d3d10
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fail = 0;
#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: %s\n", __LINE__, msg); \
        g_fail++; \
    } \
} while (0)

typedef LONG NTSTATUS;
#ifndef STATUS_SUCCESS
#define STATUS_SUCCESS            ((NTSTATUS)0x00000000L)
#endif
#ifndef STATUS_NOT_SUPPORTED
#define STATUS_NOT_SUPPORTED      ((NTSTATUS)0xC00000BBL)
#endif
#ifndef STATUS_NOT_FOUND
#define STATUS_NOT_FOUND          ((NTSTATUS)0xC0000225L)
#endif

static void test_av06_long_strings(void)
{
    const size_t N = 5000;
    WCHAR *wlong = (WCHAR *)malloc((N + 1) * sizeof(WCHAR));
    char  *along = (char *)malloc(N + 1);
    CHECK(wlong && along, "alloc 5000-char buffers");
    if (!wlong || !along) return;
    for (size_t i = 0; i < N; i++) {
        wlong[i] = (WCHAR)(L'A' + (i % 26));
        along[i] = (char)('a' + (i % 26));
    }
    wlong[N] = 0;
    along[N] = 0;

    /* 1. activeds: ADsSetLastError / ADsGetLastError (>255 text, >63 provider) */
    HMODULE hads = LoadLibraryA("activeds.dll");
    CHECK(hads != NULL, "load activeds.dll");
    if (hads) {
        typedef void (WINAPI *set_err_t)(DWORD, LPCWSTR, LPCWSTR);
        typedef HRESULT (WINAPI *get_err_t)(DWORD *, LPWSTR, DWORD, LPWSTR, DWORD);
        set_err_t pSet = (set_err_t)(void *)GetProcAddress(hads, "ADsSetLastError");
        get_err_t pGet = (get_err_t)(void *)GetProcAddress(hads, "ADsGetLastError");
        CHECK(pSet && pGet, "ADsSet/GetLastError exports");
        if (pSet && pGet) {
            WCHAR prov[512];
            for (size_t i = 0; i < 500; i++) prov[i] = (WCHAR)(L'P' + (i % 10));
            prov[500] = 0;
            pSet(0x12345, wlong, prov);
            DWORD err = 0;
            WCHAR *got_txt = (WCHAR *)calloc(N + 16, sizeof(WCHAR));
            WCHAR got_prov[520] = {0};
            HRESULT hr = pGet(&err, got_txt, (DWORD)(N + 16), got_prov, 520);
            CHECK(hr == S_OK && err == 0x12345, "ADsGetLastError status/code");
            CHECK(wcslen(got_txt) == N && memcmp(got_txt, wlong, N * sizeof(WCHAR)) == 0,
                  "ADsGetLastError preserves full 5000-char text");
            CHECK(wcslen(got_prov) == 500 && memcmp(got_prov, prov, 500 * sizeof(WCHAR)) == 0,
                  "ADsGetLastError preserves full 500-char provider");
            pSet(0, NULL, NULL);
            free(got_txt);
        }
    }

    /* 2. apphelp: ShimDbgPrint with 5000-char fn name */
    HMODULE happ = LoadLibraryA("apphelp.dll");
    CHECK(happ != NULL, "load apphelp.dll");
    if (happ) {
        typedef BOOL (__cdecl *shim_dbg_t)(DWORD, LPCSTR, LPCSTR, ...);
        shim_dbg_t pDbg = (shim_dbg_t)(void *)GetProcAddress(happ, "ShimDbgPrint");
        CHECK(pDbg != NULL, "ShimDbgPrint export");
        if (pDbg) {
            BOOL ok = pDbg(0, along, "h53 test %d", 42);
            CHECK(ok == TRUE, "ShimDbgPrint accepts 5000-char fn");
        }
    }

    /* 3. bcrypt: >256-char alg/provider/property/blob names return NOT_FOUND / NOT_SUPPORTED, not INVALID_PARAMETER */
    HMODULE hbc = LoadLibraryA("bcrypt.dll");
    CHECK(hbc != NULL, "load bcrypt.dll");
    if (hbc) {
        typedef NTSTATUS (WINAPI *open_alg_t)(void **, LPCWSTR, LPCWSTR, ULONG);
        typedef NTSTATUS (WINAPI *close_alg_t)(void *, ULONG);
        typedef NTSTATUS (WINAPI *get_prop_t)(void *, LPCWSTR, BYTE *, ULONG, ULONG *, ULONG);
        typedef NTSTATUS (WINAPI *set_prop_t)(void *, LPCWSTR, BYTE *, ULONG, ULONG);
        typedef NTSTATUS (WINAPI *gen_sym_t)(void *, void **, BYTE *, ULONG, BYTE *, ULONG, ULONG);
        typedef NTSTATUS (WINAPI *destroy_key_t)(void *);
        typedef NTSTATUS (WINAPI *export_key_t)(void *, void *, LPCWSTR, BYTE *, ULONG, ULONG *, ULONG);
        typedef NTSTATUS (WINAPI *import_key_t)(void *, void *, LPCWSTR, void **, BYTE *, ULONG, BYTE *, ULONG, ULONG);

        open_alg_t pOpen = (open_alg_t)(void *)GetProcAddress(hbc, "BCryptOpenAlgorithmProvider");
        close_alg_t pClose = (close_alg_t)(void *)GetProcAddress(hbc, "BCryptCloseAlgorithmProvider");
        get_prop_t pGetP = (get_prop_t)(void *)GetProcAddress(hbc, "BCryptGetProperty");
        set_prop_t pSetP = (set_prop_t)(void *)GetProcAddress(hbc, "BCryptSetProperty");
        gen_sym_t pGenSym = (gen_sym_t)(void *)GetProcAddress(hbc, "BCryptGenerateSymmetricKey");
        destroy_key_t pDelKey = (destroy_key_t)(void *)GetProcAddress(hbc, "BCryptDestroyKey");
        export_key_t pExp = (export_key_t)(void *)GetProcAddress(hbc, "BCryptExportKey");
        import_key_t pImp = (import_key_t)(void *)GetProcAddress(hbc, "BCryptImportKey");
        CHECK(pOpen && pClose && pGetP && pSetP && pGenSym && pDelKey && pExp && pImp, "bcrypt exports");
        if (pOpen && pClose && pGetP && pSetP && pGenSym && pDelKey && pExp && pImp) {
            void *h = NULL;
            NTSTATUS st = pOpen(&h, wlong, NULL, 0);
            CHECK(st == STATUS_NOT_FOUND, "BCryptOpenAlgorithmProvider 5000-char alg -> NOT_FOUND");
            st = pOpen(&h, L"SHA256", wlong, 0);
            CHECK(st == STATUS_NOT_FOUND, "BCryptOpenAlgorithmProvider 5000-char impl -> NOT_FOUND");
            st = pOpen(&h, L"AES", NULL, 0);
            CHECK(st == STATUS_SUCCESS && h != NULL, "BCryptOpenAlgorithmProvider AES");
            if (st == STATUS_SUCCESS && h) {
                ULONG res = 0;
                st = pGetP(h, wlong, NULL, 0, &res, 0);
                CHECK(st == STATUS_NOT_SUPPORTED, "BCryptGetProperty 5000-char prop -> NOT_SUPPORTED");
                st = pSetP(h, wlong, (BYTE *)L"x", 4, 0);
                CHECK(st == STATUS_NOT_SUPPORTED, "BCryptSetProperty 5000-char prop -> NOT_SUPPORTED");
                BYTE raw_key[16] = {1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16};
                void *k = NULL;
                st = pGenSym(h, &k, NULL, 0, raw_key, sizeof raw_key, 0);
                CHECK(st == STATUS_SUCCESS && k != NULL, "BCryptGenerateSymmetricKey AES");
                if (st == STATUS_SUCCESS && k) {
                    st = pExp(k, NULL, wlong, NULL, 0, &res, 0);
                    CHECK(st == STATUS_NOT_SUPPORTED, "BCryptExportKey 5000-char blob type -> NOT_SUPPORTED");
                    pDelKey(k);
                }
                void *k2 = NULL;
                st = pImp(h, NULL, wlong, &k2, NULL, 0, raw_key, sizeof raw_key, 0);
                CHECK(st == STATUS_NOT_SUPPORTED, "BCryptImportKey 5000-char blob type -> NOT_SUPPORTED");
                pClose(h, 0);
            }
        }
    }

    /* 4. iphlpapi: >4096-char interface/server strings */
    HMODULE hip = LoadLibraryA("iphlpapi.dll");
    CHECK(hip != NULL, "load iphlpapi.dll");
    if (hip) {
        typedef DWORD (WINAPI *nametoindex_t)(const char *);
        typedef DWORD (WINAPI *name2luid_a_t)(const char *, ULONG64 *);
        typedef DWORD (WINAPI *name2luid_w_t)(const WCHAR *, ULONG64 *);
        typedef DWORD (WINAPI *rem_alias_t)(const WCHAR *, const WCHAR *, ULONG64 *);
        typedef DWORD (WINAPI *nh_guid_t)(const WCHAR *, GUID *, DWORD, DWORD);
        typedef DWORD (WINAPI *set_ip_t)(char *, DWORD, DWORD, DWORD, DWORD);
        nametoindex_t pN2I = (nametoindex_t)(void *)GetProcAddress(hip, "if_nametoindex");
        name2luid_a_t pN2LA = (name2luid_a_t)(void *)GetProcAddress(hip, "ConvertInterfaceNameToLuidA");
        name2luid_w_t pN2LW = (name2luid_w_t)(void *)GetProcAddress(hip, "ConvertInterfaceNameToLuidW");
        rem_alias_t pRemA = (rem_alias_t)(void *)GetProcAddress(hip, "ConvertRemoteInterfaceAliasToLuid");
        nh_guid_t pNhG = (nh_guid_t)(void *)GetProcAddress(hip, "NhGetGuidFromInterfaceName");
        set_ip_t pSetIp = (set_ip_t)(void *)GetProcAddress(hip, "SetAdapterIpAddress");
        if (pN2I) CHECK(pN2I(along) == 0, "if_nametoindex 5000-char -> 0");
        ULONG64 luid = 1;
        if (pN2LA) {
            DWORD r = pN2LA(along, &luid);
            CHECK(r == 123 /* ERROR_INVALID_NAME */, "ConvertInterfaceNameToLuidA 5000-char -> ERROR_INVALID_NAME");
        }
        if (pN2LW) {
            DWORD r = pN2LW(wlong, &luid);
            CHECK(r == 123 /* ERROR_INVALID_NAME */, "ConvertInterfaceNameToLuidW 5000-char -> ERROR_INVALID_NAME");
        }
        if (pRemA) {
            DWORD r = pRemA(wlong, L"eth0", &luid);
            CHECK(r == 1722 /* RPC_S_SERVER_UNAVAILABLE */, "ConvertRemoteInterfaceAliasToLuid 5000-char server -> 1722");
        }
        if (pNhG) {
            GUID g = {0};
            DWORD r = pNhG(wlong, &g, 0, 0);
            CHECK(r == 1168 /* ERROR_NOT_FOUND */, "NhGetGuidFromInterfaceName 5000-char -> ERROR_NOT_FOUND");
        }
        if (pSetIp) {
            DWORD r = pSetIp(along, 1, 0, 0, 0);
            CHECK(r == 1168 /* ERROR_NOT_FOUND */, "SetAdapterIpAddress 5000-char -> ERROR_NOT_FOUND");
        }
    }

    /* 5. mf: MFIsLocallyRegisteredMimeType / SchemeHandler with 5000-char string */
    HMODULE hmf = LoadLibraryA("mf.dll");
    if (!hmf) hmf = LoadLibraryA("mfplat.dll");
    if (hmf) {
        typedef HRESULT (WINAPI *mf_reg_t)(LPCWSTR, BOOL *);
        mf_reg_t pMime = (mf_reg_t)(void *)GetProcAddress(hmf, "MFIsLocallyRegisteredMimeType");
        mf_reg_t pScheme = (mf_reg_t)(void *)GetProcAddress(hmf, "MFIsLocallyRegisteredSchemeHandler");
        if (pMime) {
            BOOL reg = TRUE;
            HRESULT hr = pMime(wlong, &reg);
            CHECK(hr == S_OK && reg == FALSE, "MFIsLocallyRegisteredMimeType 5000-char -> S_OK/FALSE");
        }
        if (pScheme) {
            BOOL reg = TRUE;
            HRESULT hr = pScheme(wlong, &reg);
            CHECK(hr == S_OK && reg == FALSE, "MFIsLocallyRegisteredSchemeHandler 5000-char -> S_OK/FALSE");
        }
    }

    /* 6. kernel32: DelayLoadFailureHook with 5000-char dll & proc */
    HMODULE hk32 = GetModuleHandleA("kernel32.dll");
    if (hk32) {
        typedef void *(WINAPI *dlfh_t)(LPCSTR, LPCSTR);
        dlfh_t pDlfh = (dlfh_t)(void *)GetProcAddress(hk32, "DelayLoadFailureHook");
        CHECK(pDlfh != NULL, "DelayLoadFailureHook export");
        if (pDlfh) {
            void *stub = pDlfh(along, along);
            CHECK(stub != NULL, "DelayLoadFailureHook 5000-char dll/proc returns non-NULL");
        }
    }

    /* 7. shell32 #211 (Printers_GetPidl) with 5000-char name */
    HMODULE hs32 = LoadLibraryA("shell32.dll");
    CHECK(hs32 != NULL, "load shell32.dll");
    if (hs32) {
        typedef void *(WINAPI *pgetpidl_t)(const void *, LPCWSTR, ULONG_PTR, ULONG_PTR);
        typedef void (WINAPI *ilfree_t)(void *);
        pgetpidl_t pGetPidl = (pgetpidl_t)(void *)GetProcAddress(hs32, (LPCSTR)(ULONG_PTR)211);
        ilfree_t pILFree = (ilfree_t)(void *)GetProcAddress(hs32, "ILFree");
        CHECK(pGetPidl && pILFree, "shell32 #211 + ILFree exports");
        if (pGetPidl && pILFree) {
            void *pidl = pGetPidl(NULL, wlong, 0, 0);
            CHECK(pidl != NULL, "Printers_GetPidl accepts 5000-char printer name");
            if (pidl) pILFree(pidl);
            /* Over 16-bit SHITEMID wire limit (>32765 WCHARs) must cleanly return NULL without wrapping cb */
            WCHAR *whuge = (WCHAR *)malloc(33000 * sizeof(WCHAR));
            if (whuge) {
                for (size_t i = 0; i < 32999; i++) whuge[i] = L'X';
                whuge[32999] = 0;
                void *pidl2 = pGetPidl(NULL, whuge, 0, 0);
                CHECK(pidl2 == NULL, "Printers_GetPidl rejects >UINT16_MAX SHITEMID wire length");
                if (pidl2) pILFree(pidl2);
                free(whuge);
            }
        }
    }

    /* 8. crypt32: CryptSignCertificate with 5000-char unknown OID must not fail with ACCESS_VIOLATION */
    HMODULE hc32 = LoadLibraryA("crypt32.dll");
    CHECK(hc32 != NULL, "load crypt32.dll");
    if (hc32) {
        struct alg_id_s { const char *pszObjId; DWORD cb; BYTE *pb; };
        typedef BOOL (WINAPI *sign_cert_t)(ULONG_PTR, DWORD, DWORD, const BYTE *, DWORD, struct alg_id_s *, const void *, BYTE *, DWORD *);
        sign_cert_t pSign = (sign_cert_t)(void *)GetProcAddress(hc32, "CryptSignCertificate");
        CHECK(pSign != NULL, "CryptSignCertificate export");
        if (pSign) {
            struct alg_id_s alg = { along, 0, NULL };
            BYTE tbs[4] = { 1, 2, 3, 4 };
            DWORD slen = 0;
            SetLastError(0);
            BOOL ok = pSign(0, 0, 1, tbs, sizeof tbs, &alg, NULL, NULL, &slen);
            DWORD gle = GetLastError();
            CHECK(!ok && gle != 0xC0000005u, "CryptSignCertificate 5000-char OID does not fail with ACCESS_VIOLATION");
        }
    }

    free(wlong);
    free(along);
}

static void test_uni04_getline(void)
{
    /* 1. ntdll: NtQuerySystemInformation(SystemProcessInformation=5) */
    HMODULE hnt = GetModuleHandleA("ntdll.dll");
    CHECK(hnt != NULL, "ntdll handle");
    if (hnt) {
        typedef NTSTATUS (WINAPI *nqsi_t)(ULONG, void *, ULONG, ULONG *);
        nqsi_t pNqsi = (nqsi_t)(void *)GetProcAddress(hnt, "NtQuerySystemInformation");
        CHECK(pNqsi != NULL, "NtQuerySystemInformation export");
        if (pNqsi) {
            ULONG need = 0;
            pNqsi(5, NULL, 0, &need);
            ULONG sz = need ? need + 65536 : 262144;
            void *buf = malloc(sz);
            CHECK(buf != NULL, "alloc SPI buffer");
            if (buf) {
                NTSTATUS st = pNqsi(5, buf, sz, &need);
                CHECK(st == STATUS_SUCCESS && need > 0, "NtQuerySystemInformation(5) succeeds");
                free(buf);
            }
        }
    }

    /* 2. wininet: InternetGetConnectedState */
    HMODULE hinet = LoadLibraryA("wininet.dll");
    CHECK(hinet != NULL, "load wininet.dll");
    if (hinet) {
        typedef BOOL (WINAPI *igcs_t)(DWORD *, DWORD);
        igcs_t pIgcs = (igcs_t)(void *)GetProcAddress(hinet, "InternetGetConnectedState");
        CHECK(pIgcs != NULL, "InternetGetConnectedState export");
        if (pIgcs) {
            DWORD flags = 0xDEADBEEF;
            (void)pIgcs(&flags, 0);
            CHECK(flags != 0xDEADBEEF && (flags & 0x10u) != 0, "InternetGetConnectedState writes valid flags");
        }
    }

    /* 3. wmi: Win32_OperatingSystem (boot_time /proc/stat) + Win32_IP4RouteTable (/proc/net/route) */
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr) || hr == RPC_E_CHANGED_MODE, "CoInitializeEx");
    static const GUID CLSID_WbemLocator_ = { 0x4590f811, 0x1d3a, 0x11d0, { 0x89, 0x1f, 0x00, 0xaa, 0x00, 0x4b, 0x2e, 0x24 } };
    static const GUID IID_IWbemLocator_  = { 0xdc12a687, 0x737f, 0x11cf, { 0x88, 0x4d, 0x00, 0xaa, 0x00, 0x4b, 0x2e, 0x24 } };
    void *loc = NULL;
    hr = CoCreateInstance(&CLSID_WbemLocator_, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemLocator_, &loc);
    CHECK(SUCCEEDED(hr) && loc != NULL, "CoCreateInstance(WbemLocator)");
    if (SUCCEEDED(hr) && loc) {
        typedef HRESULT (WINAPI *conn_t)(void *, BSTR, BSTR, BSTR, BSTR, LONG, BSTR, void *, void **);
        typedef HRESULT (WINAPI *execq_t)(void *, BSTR, BSTR, LONG, void *, void **);
        typedef ULONG (WINAPI *rel_t)(void *);
        void **lvt = *(void ***)loc;
        void *svc = NULL;
        BSTR ns = SysAllocString(L"ROOT\\CIMV2");
        hr = ((conn_t)lvt[3])(loc, ns, NULL, NULL, NULL, 0, NULL, NULL, &svc);
        SysFreeString(ns);
        CHECK(SUCCEEDED(hr) && svc != NULL, "IWbemLocator::ConnectServer");
        if (SUCCEEDED(hr) && svc) {
            void **svt = *(void ***)svc;
            BSTR wql = SysAllocString(L"WQL");
            BSTR q1 = SysAllocString(L"SELECT LastBootUpTime FROM Win32_OperatingSystem");
            BSTR q2 = SysAllocString(L"SELECT Destination, Mask FROM Win32_IP4RouteTable");
            void *en1 = NULL, *en2 = NULL;
            HRESULT hr1 = ((execq_t)svt[20])(svc, wql, q1, 0, NULL, &en1);
            HRESULT hr2 = ((execq_t)svt[20])(svc, wql, q2, 0, NULL, &en2);
            CHECK(SUCCEEDED(hr1) && en1 != NULL, "WMI Win32_OperatingSystem ExecQuery");
            CHECK(SUCCEEDED(hr2) && en2 != NULL, "WMI Win32_IP4RouteTable ExecQuery");
            if (en1) ((rel_t)(*(void ***)en1)[2])(en1);
            if (en2) ((rel_t)(*(void ***)en2)[2])(en2);
            SysFreeString(wql);
            SysFreeString(q1);
            SysFreeString(q2);
            ((rel_t)svt[2])(svc);
        }
        ((rel_t)lvt[2])(loc);
    }
    CoUninitialize();
}

static void test_prf08_winapi_dispatchers(void)
{
    /* 1. bcryptprimitives -> tt_bcp_get_interface (WINAPI across bcryptprimitives.cpp & crypto.cpp) */
    HMODULE hbcp = LoadLibraryA("bcryptprimitives.dll");
    CHECK(hbcp != NULL, "load bcryptprimitives.dll");
    if (hbcp) {
        typedef NTSTATUS (WINAPI *get_iface_t)(LPCWSTR, LPCWSTR, void **, ULONG);
        typedef NTSTATUS (WINAPI *get_rng_t)(LPCWSTR, void **, ULONG);
        get_iface_t pHash = (get_iface_t)(void *)GetProcAddress(hbcp, "GetHashInterface");
        get_iface_t pCiph = (get_iface_t)(void *)GetProcAddress(hbcp, "GetCipherInterface");
        get_rng_t pRng = (get_rng_t)(void *)GetProcAddress(hbcp, "GetRngInterface");
        CHECK(pHash && pCiph && pRng, "bcryptprimitives Get*Interface exports");
        if (pHash && pCiph && pRng) {
            void *t1 = NULL, *t2 = NULL, *t3 = NULL;
            CHECK(pHash(NULL, L"SHA256", &t1, 0) == STATUS_SUCCESS && t1 != NULL, "GetHashInterface(SHA256)");
            CHECK(pCiph(NULL, L"AES", &t2, 0) == STATUS_SUCCESS && t2 != NULL, "GetCipherInterface(AES)");
            CHECK(pRng(NULL, &t3, 0) == STATUS_SUCCESS && t3 != NULL, "GetRngInterface()");
            void *tbad = (void *)0x1234;
            CHECK(pHash(NULL, L"AES", &tbad, 0) == STATUS_NOT_SUPPORTED && tbad == (void *)0x1234,
                  "GetHashInterface wrong class -> NOT_SUPPORTED");
        }
    }

    /* 2. gdi32: GdiConvert* -> validate_gdi_handle_type (WINAPI) */
    HMODULE hgdi = LoadLibraryA("gdi32.dll");
    CHECK(hgdi != NULL, "load gdi32.dll");
    if (hgdi) {
        typedef HGDIOBJ (WINAPI *conv_t)(HGDIOBJ);
        conv_t pBmp = (conv_t)(void *)GetProcAddress(hgdi, "GdiConvertBitmap");
        conv_t pBr  = (conv_t)(void *)GetProcAddress(hgdi, "GdiConvertBrush");
        conv_t pRgn = (conv_t)(void *)GetProcAddress(hgdi, "GdiConvertRegion");
        CHECK(pBmp && pBr && pRgn, "GdiConvert* exports");
        if (pBmp && pBr && pRgn) {
            HBITMAP hbm = CreateBitmap(4, 4, 1, 32, NULL);
            HBRUSH hbr = CreateSolidBrush(RGB(10, 20, 30));
            HRGN hrgn = CreateRectRgn(0, 0, 8, 8);
            CHECK(hbm && pBmp(hbm) == hbm, "GdiConvertBitmap valid");
            CHECK(hbr && pBr(hbr) == hbr, "GdiConvertBrush valid");
            CHECK(hrgn && pRgn(hrgn) == hrgn, "GdiConvertRegion valid");
            CHECK(pBmp((HGDIOBJ)hbr) == NULL && GetLastError() == ERROR_INVALID_HANDLE, "GdiConvertBitmap wrong type");
            if (hbm) DeleteObject(hbm);
            if (hbr) DeleteObject(hbr);
            if (hrgn) DeleteObject(hrgn);
        }
    }

    /* 3. kernelbase: AppPolicyGet* -> app_policy_ok (WINAPI) */
    HMODULE hkb = GetModuleHandleA("kernelbase.dll");
    if (!hkb) hkb = LoadLibraryA("kernelbase.dll");
    CHECK(hkb != NULL, "kernelbase.dll handle");
    if (hkb) {
        typedef LONG (WINAPI *app_pol_t)(HANDLE, int *);
        app_pol_t pTerm = (app_pol_t)(void *)GetProcAddress(hkb, "AppPolicyGetProcessTerminationMethod");
        app_pol_t pWin  = (app_pol_t)(void *)GetProcAddress(hkb, "AppPolicyGetWindowingModel");
        app_pol_t pClr  = (app_pol_t)(void *)GetProcAddress(hkb, "AppPolicyGetClrCompat");
        CHECK(pTerm && pWin && pClr, "AppPolicyGet* exports");
        if (pTerm && pWin && pClr) {
            int v1 = -1, v2 = -1, v3 = -1;
            HANDLE tok = (HANDLE)(LONG_PTR)-4;
            CHECK(pTerm(tok, &v1) == 0 && v1 == 0, "AppPolicyGetProcessTerminationMethod");
            CHECK(pWin(tok, &v2) == 0 && v2 == 2, "AppPolicyGetWindowingModel");
            CHECK(pClr(tok, &v3) == 0 && v3 == 1, "AppPolicyGetClrCompat");
            CHECK(pTerm(NULL, &v1) == ERROR_INVALID_PARAMETER, "AppPolicy NULL token");
        }
    }

    /* 4. netapi32: is_local_server (WINAPI across netapi32.cpp & netapi32_ext.cpp) */
    HMODULE hnet = LoadLibraryA("netapi32.dll");
    CHECK(hnet != NULL, "load netapi32.dll");
    if (hnet) {
        typedef DWORD (WINAPI *srv_info_t)(LPCWSTR, DWORD, BYTE **);
        typedef DWORD (WINAPI *buf_free_t)(void *);
        srv_info_t pSrv = (srv_info_t)(void *)GetProcAddress(hnet, "NetServerGetInfo");
        buf_free_t pFree = (buf_free_t)(void *)GetProcAddress(hnet, "NetApiBufferFree");
        CHECK(pSrv && pFree, "NetServerGetInfo/NetApiBufferFree exports");
        if (pSrv && pFree) {
            BYTE *buf = NULL;
            DWORD r = pSrv(NULL, 100, &buf);
            CHECK(r == 0 && buf != NULL, "NetServerGetInfo(NULL, 100)");
            if (buf) pFree(buf);
            buf = NULL;
            r = pSrv(L"\\\\localhost", 100, &buf);
            CHECK(r == 0 && buf != NULL, "NetServerGetInfo(localhost, 100)");
            if (buf) pFree(buf);
            buf = NULL;
            r = pSrv(L"\\\\definitely-not-local-h53", 100, &buf);
            CHECK(r != 0 && buf == NULL, "NetServerGetInfo(remote) rejected");
        }
    }

    /* 5. d3d10: load + verify D3D10CreateEffectFromMemory export available */
    HMODULE hd3d10 = LoadLibraryA("d3d10.dll");
    CHECK(hd3d10 != NULL, "load d3d10.dll");
    if (hd3d10) {
        CHECK(GetProcAddress(hd3d10, "D3D10CreateEffectFromMemory") != NULL, "D3D10CreateEffectFromMemory export");
    }
}

int main(void)
{
    test_av06_long_strings();
    test_uni04_getline();
    test_prf08_winapi_dispatchers();
    if (g_fail == 0) {
        printf("TEST_H53_P2_PRF8_AV6_1440 OK\n");
        return 0;
    }
    fprintf(stderr, "TEST_H53_P2_PRF8_AV6_1440 FAILED (%d failures)\n", g_fail);
    return 1;
}
