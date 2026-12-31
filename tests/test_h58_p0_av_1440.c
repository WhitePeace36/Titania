#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

typedef LONG NTSTATUS_;
#define ST_SUCCESS_          ((NTSTATUS_)0x00000000)
#define ST_ACCESS_VIOLATION_ ((NTSTATUS_)0xC0000005)
#define WS_E_INSUFF_BUF_     ((HRESULT)0x8007007A)

typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR  Buffer;
} UNICODE_STRING_;

static void test_websocket_parity(void *ro)
{
    HMODULE hm = LoadLibraryA("websocket.dll");
    CHECK(hm != NULL, "LoadLibrary(websocket.dll)");
    if (!hm) return;
    typedef HRESULT (WINAPI *fn_t)(int, PVOID, ULONG *);
    fn_t get_prop = (fn_t)GetProcAddress(hm, "WebSocketGetGlobalProperty");
    CHECK(get_prop != NULL, "GetProcAddress(WebSocketGetGlobalProperty)");
    if (!get_prop) return;

    /* Win11 26100 oracle (sweep94): pvValue == NULL -> E_INVALIDARG with *pulSize unchanged */
    ULONG sz = 0, val = 0;
    HRESULT hr = get_prop(6 /* WEB_SOCKET_SUPPORTED_VERSIONS_PROPERTY_TYPE */, NULL, &sz);
    CHECK(hr == E_INVALIDARG && sz == 0,
          "WebSocketGetGlobalProperty(NULL, &0) hr=0x%08lx sz=%lu", (unsigned long)hr, (unsigned long)sz);

    sz = sizeof(ULONG);
    hr = get_prop(6, NULL, &sz);
    CHECK(hr == E_INVALIDARG && sz == sizeof(ULONG),
          "WebSocketGetGlobalProperty(NULL, &4) hr=0x%08lx sz=%lu", (unsigned long)hr, (unsigned long)sz);

    /* Non-NULL pvValue with insufficient size -> ERROR_INSUFFICIENT_BUFFER + required size */
    sz = 0;
    hr = get_prop(6, &val, &sz);
    CHECK(hr == WS_E_INSUFF_BUF_ && sz == sizeof(ULONG),
          "WebSocketGetGlobalProperty(VERSIONS, &val, &0) hr=0x%08lx sz=%lu", (unsigned long)hr, (unsigned long)sz);

    sz = 0;
    hr = get_prop(5 /* WEB_SOCKET_KEEPALIVE_INTERVAL_PROPERTY_TYPE */, &val, &sz);
    CHECK(hr == WS_E_INSUFF_BUF_ && sz == sizeof(ULONG),
          "WebSocketGetGlobalProperty(KEEPALIVE, &val, &0) hr=0x%08lx sz=%lu", (unsigned long)hr, (unsigned long)sz);

    /* Valid query */
    val = 0;
    sz = sizeof(ULONG);
    hr = get_prop(6, &val, &sz);
    CHECK(hr == S_OK && val == 13 && sz == sizeof(ULONG),
          "WebSocketGetGlobalProperty valid hr=0x%08lx val=%lu sz=%lu", (unsigned long)hr, (unsigned long)val, (unsigned long)sz);

    /* Bad pointers */
    hr = get_prop(6, &val, (ULONG *)ro);
    CHECK(hr == E_INVALIDARG, "WebSocketGetGlobalProperty(ro size) hr=0x%08lx", (unsigned long)hr);
    sz = sizeof(ULONG);
    hr = get_prop(6, ro, &sz);
    CHECK(hr == E_INVALIDARG, "WebSocketGetGlobalProperty(ro buf) hr=0x%08lx", (unsigned long)hr);
}

static void test_nt_win32k_bad_out(void *ro, void *noacc)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    CHECK(nt != NULL, "GetModuleHandle(ntdll)");
    if (!nt) return;

    typedef NTSTATUS_ (WINAPI *nt_cmp_tok_t)(HANDLE, HANDLE, BOOLEAN *);
    typedef NTSTATUS_ (WINAPI *nt_luid_t)(LUID *);
    typedef NTSTATUS_ (WINAPI *nt_uuids_t)(ULONGLONG *, ULONG *, ULONG *, BYTE *);
    typedef NTSTATUS_ (WINAPI *nt_filt_t)(HANDLE, ULONG, const void *, const void *, const void *, HANDLE *);
    typedef NTSTATUS_ (WINAPI *nt_qit_t)(HANDLE, int, void *, ULONG, ULONG *);
    typedef NTSTATUS_ (WINAPI *nt_qst_t)(LARGE_INTEGER *);
    typedef NTSTATUS_ (WINAPI *nt_qpc_t)(LARGE_INTEGER *, LARGE_INTEGER *);
    typedef NTSTATUS_ (WINAPI *nt_qtr_t)(ULONG *, ULONG *, ULONG *);
    typedef NTSTATUS_ (WINAPI *nt_str_t)(ULONG, BOOLEAN, ULONG *);
    typedef NTSTATUS_ (WINAPI *nt_add_atom_t)(const WCHAR *, ULONG, USHORT *);
    typedef NTSTATUS_ (WINAPI *nt_find_atom_t)(const WCHAR *, ULONG, USHORT *);
    typedef NTSTATUS_ (WINAPI *nt_qia_t)(USHORT, int, void *, ULONG, ULONG *);
    typedef NTSTATUS_ (WINAPI *nt_pwr_t)(int, void *, ULONG, void *, ULONG);
    typedef NTSTATUS_ (WINAPI *nt_qsie_t)(int, void *, ULONG, void *, ULONG, ULONG *);
    typedef NTSTATUS_ (WINAPI *nt_qsat_t)(HANDLE, const UNICODE_STRING_ *, ULONG, void *, ULONG, ULONG *);
    typedef NTSTATUS_ (WINAPI *nt_pss_t)(HANDLE, void *, void *, SIZE_T, SIZE_T *);

    nt_cmp_tok_t pCmpTok = (nt_cmp_tok_t)GetProcAddress(nt, "NtCompareTokens");
    nt_luid_t pLuid = (nt_luid_t)GetProcAddress(nt, "NtAllocateLocallyUniqueId");
    nt_uuids_t pUuids = (nt_uuids_t)GetProcAddress(nt, "NtAllocateUuids");
    nt_filt_t pFilt = (nt_filt_t)GetProcAddress(nt, "NtFilterToken");
    nt_qit_t pQit = (nt_qit_t)GetProcAddress(nt, "NtQueryInformationToken");
    nt_qst_t pQst = (nt_qst_t)GetProcAddress(nt, "NtQuerySystemTime");
    nt_qpc_t pQpc = (nt_qpc_t)GetProcAddress(nt, "NtQueryPerformanceCounter");
    nt_qtr_t pQtr = (nt_qtr_t)GetProcAddress(nt, "NtQueryTimerResolution");
    nt_str_t pStr = (nt_str_t)GetProcAddress(nt, "NtSetTimerResolution");
    nt_add_atom_t pAddAtom = (nt_add_atom_t)GetProcAddress(nt, "NtAddAtom");
    nt_find_atom_t pFindAtom = (nt_find_atom_t)GetProcAddress(nt, "NtFindAtom");
    nt_qia_t pQia = (nt_qia_t)GetProcAddress(nt, "NtQueryInformationAtom");
    nt_pwr_t pPwr = (nt_pwr_t)GetProcAddress(nt, "NtPowerInformation");
    nt_qsie_t pQsie = (nt_qsie_t)GetProcAddress(nt, "NtQuerySystemInformationEx");
    nt_qsat_t pQsat = (nt_qsat_t)GetProcAddress(nt, "NtQuerySecurityAttributesToken");
    nt_pss_t pPss = (nt_pss_t)GetProcAddress(nt, "NtPssCaptureVaSpaceBulk");

    HANDLE hTok = NULL;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &hTok), "OpenProcessToken");
    if (hTok) {
        if (pCmpTok) CHECK(pCmpTok(hTok, hTok, (BOOLEAN *)ro) == ST_ACCESS_VIOLATION_, "NtCompareTokens ro");
        if (pFilt) {
            CHECK(pFilt(hTok, 0, NULL, NULL, NULL, (HANDLE *)ro) == ST_ACCESS_VIOLATION_, "NtFilterToken ro");
            HANDLE hOut = NULL;
            CHECK(pFilt(hTok, 0, NULL, NULL, NULL, &hOut) == ST_SUCCESS_ && hOut != NULL, "NtFilterToken valid");
            if (hOut) CloseHandle(hOut);
        }
        if (pQit) {
            ULONG ret = 0;
            BYTE buf[32] = {};
            CHECK(pQit(hTok, 20, buf, 4, (ULONG *)ro) == ST_ACCESS_VIOLATION_, "NtQueryInformationToken ro ret");
            CHECK(pQit(hTok, 15, ro, 4, &ret) == ST_ACCESS_VIOLATION_, "NtQueryInformationToken ro info");
        }
        if (pQsat) {
            ULONG ret = 0;
            CHECK(pQsat(hTok, NULL, 0, ro, 32, &ret) == ST_ACCESS_VIOLATION_, "NtQuerySecurityAttributesToken ro");
        }
        CloseHandle(hTok);
    }

    if (pLuid) CHECK(pLuid((LUID *)ro) == ST_ACCESS_VIOLATION_, "NtAllocateLocallyUniqueId ro");
    if (pUuids) {
        ULONGLONG t = 0; ULONG rng = 0, seq = 0;
        CHECK(pUuids(&t, &rng, &seq, (BYTE *)ro) == ST_ACCESS_VIOLATION_, "NtAllocateUuids ro");
    }
    if (pQst) CHECK(pQst((LARGE_INTEGER *)ro) == ST_ACCESS_VIOLATION_, "NtQuerySystemTime ro");
    if (pQpc) {
        LARGE_INTEGER c = {};
        CHECK(pQpc((LARGE_INTEGER *)ro, NULL) == ST_ACCESS_VIOLATION_, "NtQueryPerformanceCounter ro c");
        CHECK(pQpc(&c, (LARGE_INTEGER *)ro) == ST_ACCESS_VIOLATION_, "NtQueryPerformanceCounter ro f");
    }
    if (pQtr) {
        ULONG a = 0, b = 0;
        CHECK(pQtr((ULONG *)ro, &a, &b) == ST_ACCESS_VIOLATION_, "NtQueryTimerResolution ro");
    }
    if (pStr) CHECK(pStr(5000, FALSE, (ULONG *)ro) == ST_ACCESS_VIOLATION_, "NtSetTimerResolution ro");

    if (pAddAtom && pFindAtom && pQia) {
        const WCHAR nm[] = L"H58AtomTest";
        CHECK(pAddAtom(nm, (ULONG)(wcslen(nm) * 2), (USHORT *)ro) == ST_ACCESS_VIOLATION_, "NtAddAtom ro");
        USHORT atom = 0;
        CHECK(pAddAtom(nm, (ULONG)(wcslen(nm) * 2), &atom) == ST_SUCCESS_ && atom != 0, "NtAddAtom valid");
        CHECK(pFindAtom(nm, (ULONG)(wcslen(nm) * 2), (USHORT *)ro) == ST_ACCESS_VIOLATION_, "NtFindAtom ro");
        ULONG ret = 0;
        CHECK(pQia(atom, 0, ro, 64, &ret) == ST_ACCESS_VIOLATION_, "NtQueryInformationAtom ro");
        typedef NTSTATUS_ (WINAPI *nt_del_atom_t)(USHORT);
        nt_del_atom_t pDel = (nt_del_atom_t)GetProcAddress(nt, "NtDeleteAtom");
        if (pDel && atom) pDel(atom);
    }

    if (pPwr) {
        CHECK(pPwr(12, NULL, 0, ro, 32) == ST_ACCESS_VIOLATION_, "NtPowerInformation(12) ro");
        CHECK(pPwr(14, NULL, 0, ro, 8) == ST_ACCESS_VIOLATION_, "NtPowerInformation(14) ro");
        CHECK(pPwr(16, NULL, 0, ro, 4) == ST_ACCESS_VIOLATION_, "NtPowerInformation(16) ro");
    }
    if (pQsie) {
        USHORT grp = 0;
        CHECK(pQsie(83, &grp, sizeof grp, ro, 64, NULL) == ST_ACCESS_VIOLATION_, "NtQuerySystemInformationEx ro");
    }
    if (pPss) {
        SIZE_T rl = 0;
        CHECK(pPss(GetCurrentProcess(), NULL, ro, 256, &rl) == ST_ACCESS_VIOLATION_, "NtPssCaptureVaSpaceBulk ro");
    }

    /* win32u NtUserGetIconSize + NtGdiGetDCDword */
    HMODULE w32u = LoadLibraryA("win32u.dll");
    if (w32u) {
        typedef BOOL (WINAPI *icon_sz_t)(HANDLE, UINT, LONG *, LONG *);
        icon_sz_t pIconSz = (icon_sz_t)GetProcAddress(w32u, "NtUserGetIconSize");
        if (pIconSz) {
            HICON ic = LoadIconW(NULL, (LPCWSTR)IDI_APPLICATION);
            if (ic) {
                LONG w = 0, h = 0;
                CHECK(!pIconSz(ic, 0, (LONG *)ro, &h), "NtUserGetIconSize ro w");
                CHECK(!pIconSz(ic, 0, &w, (LONG *)noacc), "NtUserGetIconSize noacc h");
                CHECK(pIconSz(ic, 0, &w, &h) && w > 0 && h > 0, "NtUserGetIconSize valid");
            }
        }
    }
}

static void test_subsystems_bad_out(void *ro, void *noacc)
{
    /* iphlpapi */
    HMODULE hip = LoadLibraryA("iphlpapi.dll");
    if (hip) {
        typedef DWORD (WINAPI *cl2m_t)(ULONG, ULONG *);
        typedef DWORD (WINAPI *ca2l_t)(const WCHAR *, ULONG64 *);
        typedef DWORD (WINAPI *cm2l_t)(ULONG, BYTE *);
        typedef DWORD (WINAPI *gies_t)(DWORD, WCHAR *, DWORD *);
        typedef DWORD (WINAPI *gni_t)(const GUID *, DWORD *, ULONG *, WCHAR *, ULONG);
        cl2m_t pCl2m = (cl2m_t)GetProcAddress(hip, "ConvertLengthToIpv4Mask");
        ca2l_t pCa2l = (ca2l_t)GetProcAddress(hip, "ConvertInterfaceAliasToLuid");
        cm2l_t pCm2l = (cm2l_t)GetProcAddress(hip, "ConvertIpv4MaskToLength");
        gies_t pGies = (gies_t)GetProcAddress(hip, "GetIpErrorString");
        gni_t pGni = (gni_t)GetProcAddress(hip, "GetNetworkInformation");
        if (pCl2m) CHECK(pCl2m(24, (ULONG *)ro) == ERROR_INVALID_PARAMETER, "ConvertLengthToIpv4Mask ro");
        if (pCa2l) {
            ULONG64 luid = 0;
            CHECK(pCa2l((const WCHAR *)noacc, &luid) == ERROR_INVALID_PARAMETER, "ConvertInterfaceAliasToLuid noacc");
            CHECK(pCa2l(L"lo", (ULONG64 *)ro) == ERROR_INVALID_PARAMETER, "ConvertInterfaceAliasToLuid ro");
        }
        if (pCm2l) CHECK(pCm2l(0, (BYTE *)ro) == ERROR_INVALID_PARAMETER, "ConvertIpv4MaskToLength ro");
        if (pGies) {
            DWORD sz = 64;
            WCHAR buf[64];
            CHECK(pGies(11001, buf, (DWORD *)ro) == ERROR_INVALID_PARAMETER, "GetIpErrorString ro sz");
            CHECK(pGies(11001, (WCHAR *)ro, &sz) == ERROR_INVALID_PARAMETER, "GetIpErrorString ro buf");
        }
        if (pGni) {
            DWORD comp = 0; ULONG site = 0;
            CHECK(pGni((const GUID *)noacc, &comp, &site, NULL, 0) == ERROR_INVALID_PARAMETER, "GetNetworkInformation noacc");
        }
    }

    /* ole32 monikers */
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    IMoniker *m = NULL;
    CHECK(CreateFileMoniker(L"C:\\h58.txt", (IMoniker **)ro) == E_POINTER, "CreateFileMoniker ro");
    CHECK(CreateItemMoniker(L"!", L"h58", (IMoniker **)ro) == E_POINTER, "CreateItemMoniker ro");
    if (SUCCEEDED(CreateFileMoniker(L"C:\\h58.txt", &m)) && m) {
        IBindCtx *bc = NULL;
        CreateBindCtx(0, &bc);
        CHECK(m->lpVtbl->Hash(m, (DWORD *)ro) == E_POINTER, "FileMoniker::Hash ro");
        CHECK(m->lpVtbl->GetDisplayName(m, bc, NULL, (LPOLESTR *)ro) == E_POINTER, "FileMoniker::GetDisplayName ro");
        CHECK(m->lpVtbl->ComposeWith(m, m, FALSE, (IMoniker **)ro) == E_POINTER, "FileMoniker::ComposeWith ro");
        if (bc) {
            IMoniker *m2 = NULL;
            ULONG eaten = 0;
            CHECK(m->lpVtbl->ParseDisplayName(m, bc, NULL, (LPOLESTR)L"!item", (ULONG *)ro, &m2) == E_POINTER,
                  "FileMoniker::ParseDisplayName ro eaten");
            CHECK(m->lpVtbl->ParseDisplayName(m, bc, NULL, (LPOLESTR)L"!item", &eaten, (IMoniker **)ro) == E_POINTER,
                  "FileMoniker::ParseDisplayName ro out");
            bc->lpVtbl->Release(bc);
        }
        m->lpVtbl->Release(m);
    }

    /* gdiplus */
    HMODULE hgp = LoadLibraryA("gdiplus.dll");
    if (hgp) {
        typedef struct { UINT32 ver; void *cb; BOOL sup; BOOL sup_ev; } GpIn_;
        typedef int (WINAPI *gp_start_t)(ULONG_PTR *, const GpIn_ *, void *);
        typedef void (WINAPI *gp_stop_t)(ULONG_PTR);
        typedef int (WINAPI *gp_mkbmp_t)(int, int, int, void **);
        typedef int (WINAPI *gp_del_t)(void *);
        typedef int (WINAPI *gp_pcnt_t)(void *, UINT *);
        typedef int (WINAPI *gp_psz_t)(void *, UINT *, UINT *);
        typedef int (WINAPI *gp_hsz_t)(int, UINT *);
        typedef int (WINAPI *gp_thumb_t)(void *, UINT, UINT, void **, void *, void *);
        gp_start_t pStart = (gp_start_t)GetProcAddress(hgp, "GdiplusStartup");
        gp_stop_t pStop = (gp_stop_t)GetProcAddress(hgp, "GdiplusShutdown");
        gp_mkbmp_t pMk = (gp_mkbmp_t)GetProcAddress(hgp, "GdipCreateBitmapFromScan0");
        gp_del_t pDel = (gp_del_t)GetProcAddress(hgp, "GdipDisposeImage");
        gp_pcnt_t pCnt = (gp_pcnt_t)GetProcAddress(hgp, "GdipGetPropertyCount");
        gp_psz_t pPsz = (gp_psz_t)GetProcAddress(hgp, "GdipGetPropertySize");
        gp_hsz_t pHsz = (gp_hsz_t)GetProcAddress(hgp, "GdipBitmapGetHistogramSize");
        gp_thumb_t pThumb = (gp_thumb_t)GetProcAddress(hgp, "GdipGetImageThumbnail");
        ULONG_PTR tok = 0;
        GpIn_ in = { 1, NULL, FALSE, FALSE };
        if (pStart && pStart(&tok, &in, NULL) == 0) {
            typedef int (WINAPI *gp_mkbmp5_t)(int, int, int, int, BYTE *, void **);
            gp_mkbmp5_t pMk5 = (gp_mkbmp5_t)pMk;
            void *bmp = NULL;
            if (pMk5 && pMk5(4, 4, 0, 0x26200A /* PixelFormat32bppARGB */, NULL, &bmp) == 0 && bmp) {
                if (pCnt) CHECK(pCnt(bmp, (UINT *)ro) == 2 /* InvalidParameter */, "GdipGetPropertyCount ro");
                if (pPsz) {
                    UINT n = 0;
                    CHECK(pPsz(bmp, (UINT *)ro, &n) == 2, "GdipGetPropertySize ro");
                }
                if (pHsz) CHECK(pHsz(0, (UINT *)ro) == 2, "GdipBitmapGetHistogramSize ro");
                if (pThumb) CHECK(pThumb(bmp, 2, 2, (void **)ro, NULL, NULL) == 2, "GdipGetImageThumbnail ro");
                if (pDel) pDel(bmp);
            }
            if (pStop) pStop(tok);
        }
    }

    /* esent */
    HMODULE hese = LoadLibraryA("esent.dll");
    if (hese) {
        typedef LONG (WINAPI *jof_t)(const WCHAR *, ULONG_PTR *, ULONG *, ULONG *);
        jof_t pJof = (jof_t)GetProcAddress(hese, "JetOpenFileW");
        if (pJof) CHECK(pJof(L"C:\\nonexistent.edb", (ULONG_PTR *)ro, NULL, NULL) == -1003 /* JET_errInvalidParameter */, "JetOpenFileW ro");
    }

    /* pdh */
    HMODULE hpdh = LoadLibraryA("pdh.dll");
    if (hpdh) {
        typedef DWORD (WINAPI *poq_t)(const WCHAR *, DWORD_PTR, void **);
        poq_t pPoq = (poq_t)GetProcAddress(hpdh, "PdhOpenQueryW");
        if (pPoq) CHECK(pPoq(NULL, 0, (void **)ro) == 0xC0000BBDu /* PDH_INVALID_ARGUMENT */, "PdhOpenQueryW ro");
    }

    /* msi */
    HMODULE hmsi = LoadLibraryA("msi.dll");
    if (hmsi) {
        typedef UINT (WINAPI *modb_t)(const WCHAR *, const WCHAR *, DWORD *);
        modb_t pModb = (modb_t)GetProcAddress(hmsi, "MsiOpenDatabaseW");
        if (pModb) CHECK(pModb(L"C:\\h58_test.msi", (const WCHAR *)(uintptr_t)3, (DWORD *)ro) == ERROR_INVALID_PARAMETER, "MsiOpenDatabaseW ro");
    }

    /* d3drm */
    HMODULE hrm = LoadLibraryA("d3drm.dll");
    if (hrm) {
        typedef HRESULT (WINAPI *rm_create_t)(void **);
        rm_create_t pRm = (rm_create_t)GetProcAddress(hrm, "Direct3DRMCreate");
        if (pRm) CHECK(pRm((void **)ro) == E_INVALIDARG, "Direct3DRMCreate ro");
    }

    /* shell32 IShellItemImageFactory::GetImage bad *phbm */
    HMODULE hsh = LoadLibraryA("shell32.dll");
    if (hsh) {
        static const GUID IID_IShellItemImageFactory_ = { 0xbcc18b79, 0xba16, 0x442f, { 0x80,0xc4,0x8a,0x59,0xc3,0x0c,0x46,0x3b } };
        typedef HRESULT (WINAPI *sh_parse_t)(PCWSTR, IBindCtx *, REFIID, void **);
        sh_parse_t pParse = (sh_parse_t)GetProcAddress(hsh, "SHCreateItemFromParsingName");
        if (pParse) {
            typedef struct IFacVtbl_ {
                HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
                ULONG (WINAPI *AddRef)(void *);
                ULONG (WINAPI *Release)(void *);
                HRESULT (WINAPI *GetImage)(void *, SIZE, int, HBITMAP *);
            } IFacVtbl_;
            typedef struct { IFacVtbl_ *lpVtbl; } IFac_;
            IFac_ *fac = NULL;
            if (SUCCEEDED(pParse(L"C:\\", NULL, &IID_IShellItemImageFactory_, (void **)&fac)) && fac) {
                SIZE sz = { 16, 16 };
                CHECK(fac->lpVtbl->GetImage(fac, sz, 0, (HBITMAP *)ro) == E_INVALIDARG, "IShellItemImageFactory::GetImage ro");
                fac->lpVtbl->Release(fac);
            }
        }
    }

    CoUninitialize();
}

static void test_limits_lifted(void)
{
    /* H58-LIM-01: PathUnExpandEnvStringsW with >260 char USERPROFILE */
    HMODULE hshl = LoadLibraryA("shlwapi.dll");
    CHECK(hshl != NULL, "LoadLibrary(shlwapi.dll)");
    if (hshl) {
        typedef BOOL (WINAPI *unexp_t)(LPCWSTR, LPWSTR, UINT);
        unexp_t pUnexp = (unexp_t)GetProcAddress(hshl, "PathUnExpandEnvStringsW");
        if (pUnexp) {
            WCHAR old_up[1024] = {};
            DWORD old_len = GetEnvironmentVariableW(L"USERPROFILE", old_up, 1024);
            WCHAR long_up[340];
            wcscpy(long_up, L"C:\\Users\\");
            for (int i = 0; i < 280; i++) long_up[9 + i] = L'a';
            long_up[9 + 280] = 0;
            CHECK(SetEnvironmentVariableW(L"USERPROFILE", long_up), "SetEnvironmentVariableW(long USERPROFILE)");
            WCHAR in_path[400];
            wsprintfW(in_path, L"%ls\\doc.txt", long_up);
            WCHAR out_path[128] = {};
            BOOL ok = pUnexp(in_path, out_path, 128);
            CHECK(ok && wcscmp(out_path, L"%USERPROFILE%\\doc.txt") == 0,
                  "PathUnExpandEnvStringsW >260 env ok=%d", (int)ok);
            SetEnvironmentVariableW(L"USERPROFILE", old_len ? old_up : NULL);
        }

        /* H58-LIM-01: GetAcceptLanguagesW with >256 WCHAR registry value */
        typedef HRESULT (WINAPI *gal_t)(LPWSTR, DWORD *);
        gal_t pGal = (gal_t)GetProcAddress(hshl, "GetAcceptLanguagesW");
        if (pGal) {
            HKEY hk = NULL;
            if (RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\Microsoft\\Internet Explorer\\International",
                                0, NULL, 0, KEY_READ | KEY_WRITE, NULL, &hk, NULL) == 0 && hk) {
                WCHAR saved[1024] = {};
                DWORD saved_sz = sizeof(saved), saved_type = 0;
                BOOL had = (RegQueryValueExW(hk, L"AcceptLanguage", NULL, &saved_type, (BYTE *)saved, &saved_sz) == 0);
                WCHAR big[320];
                for (int i = 0; i < 300; i++) big[i] = (i % 6 == 5) ? L',' : L'e';
                big[300] = 0;
                if (RegSetValueExW(hk, L"AcceptLanguage", 0, REG_SZ, (const BYTE *)big, (DWORD)((wcslen(big) + 1) * sizeof(WCHAR))) == 0) {
                    WCHAR got[400] = {};
                    DWORD len = 400;
                    HRESULT hr = pGal(got, &len);
                    CHECK(hr == S_OK && len == 300 && wcscmp(got, big) == 0,
                          "GetAcceptLanguagesW >256 hr=0x%08lx len=%lu", (unsigned long)hr, (unsigned long)len);
                }
                if (had) RegSetValueExW(hk, L"AcceptLanguage", 0, saved_type, (const BYTE *)saved, saved_sz);
                else RegDeleteValueW(hk, L"AcceptLanguage");
                RegCloseKey(hk);
            }
        }
    }

    /* H58-LIM-02: deep child window chain (>64 levels) without hitting 64-depth cap */
    HWND root = CreateWindowExW(0, L"STATIC", L"root", WS_OVERLAPPEDWINDOW, 0, 0, 100, 100, NULL, NULL, NULL, NULL);
    CHECK(root != NULL, "CreateWindowExW root");
    if (root) {
        HWND cur = root;
        for (int i = 0; i < 70; i++) {
            HWND ch = CreateWindowExW(0, L"STATIC", L"ch", WS_CHILD, 0, 0, 10, 10, cur, NULL, NULL, NULL);
            if (!ch) break;
            cur = ch;
        }
        CHECK(GetAncestor(cur, GA_ROOT) == root, "70-deep child window chain root");
        DestroyWindow(root);
    }
}

int main(void)
{
    void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    void *noacc = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    DWORD oldp = 0;
    CHECK(ro && noacc && VirtualProtect(ro, 4096, PAGE_READONLY, &oldp), "VirtualAlloc ro/noacc");
    if (!ro || !noacc) return 1;

    test_websocket_parity(ro);
    test_nt_win32k_bad_out(ro, noacc);
    test_subsystems_bad_out(ro, noacc);
    test_limits_lifted();

    VirtualFree(ro, 0, MEM_RELEASE);
    VirtualFree(noacc, 0, MEM_RELEASE);

    if (g_fail) {
        fprintf(stderr, "TEST_H58_P0_AV_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H58_P0_AV_1440 OK\n");
    return 0;
}
