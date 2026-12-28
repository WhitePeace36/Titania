/*
 * Regression test for Wave 1260: final src/util/ polish pass
 *   1. Remaining guest_probe.h & str_conv.h stragglers
 *      (user32_*_ext, fwpuclnt, fltlib, windows.storage, msi, winspool)
 *   2. Unified src/util/ascii.h ASCII/UTF-16 case-folding & comparison
 *      (wmi, odbccp32, dplay, p2_web_script_classes / VBScript)
 *   3. Unified src/util/endian.h unaligned LE/BE readers/writers
 *      (cfb / StgCreateDocfile, msi_db, wic_codecs/wic_convert PNG+BMP, imagehlp)
 */
#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <ole2.h>
#include <oleauto.h>
#include <wbemidl.h>
#include <wincodec.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: ", __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
        g_fail++; \
    } \
} while (0)

/* ---- 1. Remaining guest_probe.h & str_conv.h stragglers ---- */
static void test_probes_and_strconv(void)
{
    /* Unmapped guest pointer (never dereferenced, must fail cleanly without crashing) */
    void *bad = VirtualAlloc(NULL, 4096, MEM_RESERVE, PAGE_NOACCESS);
    CHECK(bad != NULL, "VirtualAlloc(MEM_RESERVE) failed");
    if (!bad) return;

    /* 1a. user32_*_ext: dwm_band, mag_desk_ime, rim_inject, shell_legacy */
    HMODULE hu32 = LoadLibraryA("user32.dll");
    CHECK(hu32 != NULL, "user32 handle");
    if (hu32) {
        typedef BOOL (WINAPI *pGetProcUI)(HANDLE, void *);
        typedef BOOL (WINAPI *pGetMagEff)(void *);
        typedef LONG (WINAPI *pRimProps)(HANDLE, void *);
        typedef BOOL (WINAPI *pChkClip)(DWORD, BOOL *);

        pGetProcUI fnUI = (pGetProcUI)GetProcAddress(hu32, "GetProcessUIContextInformation");
        if (fnUI) {
            SetLastError(0);
            CHECK(fnUI(GetCurrentProcess(), bad) == FALSE && GetLastError() == ERROR_NOACCESS,
                  "GetProcessUIContextInformation bad ptr err=%lu", (unsigned long)GetLastError());
        } else {
            CHECK(0, "GetProcessUIContextInformation missing");
        }

        pGetMagEff fnMag = (pGetMagEff)GetProcAddress(hu32, "GetMagnificationDesktopColorEffect");
        if (fnMag) {
            SetLastError(0);
            CHECK(fnMag(bad) == FALSE && GetLastError() == ERROR_NOACCESS,
                  "GetMagnificationDesktopColorEffect bad ptr err=%lu", (unsigned long)GetLastError());
        } else {
            CHECK(0, "GetMagnificationDesktopColorEffect missing");
        }

        pRimProps fnRim = (pRimProps)GetProcAddress(hu32, "RIMGetDevicePropertiesLockfree");
        if (fnRim) {
            LONG st = fnRim((HANDLE)(ULONG_PTR)0x1234, bad);
            CHECK((ULONG)st == 0xC0000005u || st < 0,
                  "RIMGetDevicePropertiesLockfree bad ptr st=0x%08lx", (unsigned long)st);
        } else {
            CHECK(0, "RIMGetDevicePropertiesLockfree missing");
        }

        pChkClip fnClip = (pChkClip)GetProcAddress(hu32, "CheckProcessForClipboardAccess");
        if (fnClip) {
            SetLastError(0);
            CHECK(fnClip(GetCurrentProcessId(), (BOOL *)bad) == FALSE && GetLastError() == ERROR_NOACCESS,
                  "CheckProcessForClipboardAccess bad ptr err=%lu", (unsigned long)GetLastError());
            BOOL ok = TRUE;
            CHECK(fnClip(GetCurrentProcessId(), &ok) == TRUE && ok == FALSE,
                  "CheckProcessForClipboardAccess valid (no foreground window)");
        } else {
            CHECK(0, "CheckProcessForClipboardAccess missing");
        }
    }

    /* 1b. fwpuclnt: FwpmEngineOpen0 bad wstr & bad out pointer */
    HMODULE hfwp = LoadLibraryA("fwpuclnt.dll");
    CHECK(hfwp != NULL, "LoadLibrary fwpuclnt");
    if (hfwp) {
        typedef DWORD (WINAPI *pOpen0)(const WCHAR *, UINT32, void *, const void *, HANDLE *);
        typedef DWORD (WINAPI *pClose0)(HANDLE);
        pOpen0 fnOpen = (pOpen0)GetProcAddress(hfwp, "FwpmEngineOpen0");
        pClose0 fnClose = (pClose0)GetProcAddress(hfwp, "FwpmEngineClose0");
        CHECK(fnOpen && fnClose, "fwpuclnt exports missing");
        if (fnOpen && fnClose) {
            HANDLE eng = NULL;
            DWORD r1 = fnOpen((const WCHAR *)bad, 10, NULL, NULL, &eng);
            CHECK(r1 == 0x80320035u /* FWP_E_INVALID_PARAMETER */, "FwpmEngineOpen0 bad wstr=0x%08lx", (unsigned long)r1);
            DWORD r2 = fnOpen(NULL, 10, NULL, NULL, (HANDLE *)bad);
            CHECK(r2 == 0x80320035u /* FWP_E_INVALID_PARAMETER */, "FwpmEngineOpen0 bad out=0x%08lx", (unsigned long)r2);
            DWORD r3 = fnOpen(NULL, 10, NULL, NULL, &eng);
            CHECK(r3 == 0 && eng != NULL, "FwpmEngineOpen0 valid=0x%08lx", (unsigned long)r3);
            if (r3 == 0 && eng) fnClose(eng);
        }
        FreeLibrary(hfwp);
    }

    /* 1c. fltlib: FilterFindFirst & FilterCreate bad pointers */
    HMODULE hflt = LoadLibraryA("fltlib.dll");
    CHECK(hflt != NULL, "LoadLibrary fltlib");
    if (hflt) {
        typedef HRESULT (WINAPI *pFltCreate)(LPCWSTR, HANDLE *);
        typedef HRESULT (WINAPI *pFltFind)(DWORD, LPVOID, DWORD, LPDWORD, LPHANDLE);
        pFltCreate fnCreate = (pFltCreate)GetProcAddress(hflt, "FilterCreate");
        pFltFind fnFind = (pFltFind)GetProcAddress(hflt, "FilterFindFirst");
        CHECK(fnCreate && fnFind, "fltlib exports missing");
        if (fnCreate && fnFind) {
            HANDLE h = NULL;
            DWORD br = 0;
            HRESULT hr1 = fnCreate((LPCWSTR)bad, &h);
            CHECK(hr1 == HRESULT_FROM_WIN32(ERROR_NOACCESS), "FilterCreate bad wstr hr=0x%08lx", (unsigned long)hr1);
            HRESULT hr2 = fnFind(0, bad, 64, &br, &h);
            CHECK(hr2 == HRESULT_FROM_WIN32(ERROR_NOACCESS), "FilterFindFirst bad buf hr=0x%08lx", (unsigned long)hr2);
        }
        FreeLibrary(hflt);
    }

    /* 1d. windows.storage: HideExtension (read_wstr + lower_u16) */
    HMODULE hws = LoadLibraryA("windows.storage.dll");
    CHECK(hws != NULL, "LoadLibrary windows.storage");
    if (hws) {
        typedef BOOL (WINAPI *pHideExt)(const WCHAR *);
        pHideExt fnHide = (pHideExt)GetProcAddress(hws, "HideExtension");
        CHECK(fnHide != NULL, "HideExtension missing");
        if (fnHide) {
            CHECK(fnHide((const WCHAR *)bad) == FALSE, "HideExtension bad ptr");
            CHECK(fnHide(L"C:\\test\\SHORTCUT.LNK") == TRUE, "HideExtension .LNK");
            CHECK(fnHide(L"C:\\test\\noext") == FALSE, "HideExtension noext");
        }
        FreeLibrary(hws);
    }

    /* 1e. msi str_conv + probe stragglers */
    HMODULE hmsi = LoadLibraryA("msi.dll");
    CHECK(hmsi != NULL, "LoadLibrary msi");
    if (hmsi) {
        typedef int (WINAPI *pQStateW)(const WCHAR *);
        typedef int (WINAPI *pQStateA)(const char *);
        typedef DWORD (WINAPI *pCreateRec)(UINT);
        typedef UINT (WINAPI *pSetStrA)(DWORD, UINT, const char *);
        typedef UINT (WINAPI *pGetStrW)(DWORD, UINT, WCHAR *, DWORD *);
        typedef UINT (WINAPI *pCloseH)(DWORD);
        pQStateW qW = (pQStateW)GetProcAddress(hmsi, "MsiQueryProductStateW");
        pQStateA qA = (pQStateA)GetProcAddress(hmsi, "MsiQueryProductStateA");
        pCreateRec mkRec = (pCreateRec)GetProcAddress(hmsi, "MsiCreateRecord");
        pSetStrA setA = (pSetStrA)GetProcAddress(hmsi, "MsiRecordSetStringA");
        pGetStrW getW = (pGetStrW)GetProcAddress(hmsi, "MsiRecordGetStringW");
        pCloseH closeH = (pCloseH)GetProcAddress(hmsi, "MsiCloseHandle");
        CHECK(qW && qA && mkRec && setA && getW && closeH, "msi exports missing");
        if (qW && qA && mkRec && setA && getW && closeH) {
            CHECK(qW((const WCHAR *)bad) == -2 /* INSTALLSTATE_INVALIDARG */, "MsiQueryProductStateW bad ptr");
            CHECK(qA((const char *)bad) == -2 /* INSTALLSTATE_INVALIDARG */, "MsiQueryProductStateA bad ptr");
            DWORD rec = mkRec(2);
            CHECK(rec != 0, "MsiCreateRecord");
            if (rec) {
                CHECK(setA(rec, 1, "Wave1260-ACP-Value") == 0, "MsiRecordSetStringA");
                WCHAR wbuf[64] = {0};
                DWORD wlen = 64;
                CHECK(getW(rec, 1, wbuf, &wlen) == 0 && wcscmp(wbuf, L"Wave1260-ACP-Value") == 0,
                      "MsiRecordGetStringW mismatch");
                closeH(rec);
            }
        }
        FreeLibrary(hmsi);
    }

    /* 1f. winspool str_conv round-trip */
    HMODULE hsp = LoadLibraryA("winspool.drv");
    CHECK(hsp != NULL, "LoadLibrary winspool");
    if (hsp) {
        typedef BOOL (WINAPI *pGetDefA)(LPSTR, LPDWORD);
        typedef BOOL (WINAPI *pGetDefW)(LPWSTR, LPDWORD);
        pGetDefA defA = (pGetDefA)GetProcAddress(hsp, "GetDefaultPrinterA");
        pGetDefW defW = (pGetDefW)GetProcAddress(hsp, "GetDefaultPrinterW");
        CHECK(defA && defW, "GetDefaultPrinterA/W missing");
        if (defA && defW) {
            char pa[256] = {0};
            WCHAR pw[256] = {0};
            DWORD na = 256, nw = 256;
            CHECK(defA(pa, &na) && pa[0] != 0, "GetDefaultPrinterA");
            CHECK(defW(pw, &nw) && pw[0] != 0, "GetDefaultPrinterW");
        }
        FreeLibrary(hsp);
    }

    VirtualFree(bad, 0, MEM_RELEASE);
}

/* ---- 2. src/util/ascii.h case-folding & case-insensitive compare ---- */
typedef struct DP8Addr_ DP8Addr_;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(DP8Addr_ *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(DP8Addr_ *);
    ULONG   (WINAPI *Release)(DP8Addr_ *);
    HRESULT (WINAPI *BuildFromURLW)(DP8Addr_ *, WCHAR *);
    HRESULT (WINAPI *BuildFromURLA)(DP8Addr_ *, char *);
    HRESULT (WINAPI *Duplicate)(DP8Addr_ *, DP8Addr_ **);
    HRESULT (WINAPI *SetEqual)(DP8Addr_ *, DP8Addr_ *);
    HRESULT (WINAPI *IsEqual)(DP8Addr_ *, DP8Addr_ *);
    HRESULT (WINAPI *Clear)(DP8Addr_ *);
    HRESULT (WINAPI *GetURLW)(DP8Addr_ *, WCHAR *, DWORD *);
    HRESULT (WINAPI *GetURLA)(DP8Addr_ *, char *, DWORD *);
    HRESULT (WINAPI *GetSP)(DP8Addr_ *, GUID *);
    HRESULT (WINAPI *GetUserData)(DP8Addr_ *, void *, DWORD *);
    HRESULT (WINAPI *SetSP)(DP8Addr_ *, const GUID *);
    HRESULT (WINAPI *SetUserData)(DP8Addr_ *, const void *, DWORD);
    HRESULT (WINAPI *GetNumComponents)(DP8Addr_ *, DWORD *);
    HRESULT (WINAPI *GetComponentByName)(DP8Addr_ *, const WCHAR *, void *, DWORD *, DWORD *);
} DP8AddrVtbl_;
struct DP8Addr_ { const DP8AddrVtbl_ *lpVtbl; };

typedef struct IActiveScript_t IActiveScript_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IActiveScript_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IActiveScript_t *);
    ULONG   (WINAPI *Release)(IActiveScript_t *);
    HRESULT (WINAPI *SetScriptSite)(IActiveScript_t *, void *);
    HRESULT (WINAPI *GetScriptSite)(IActiveScript_t *, REFIID, void **);
    HRESULT (WINAPI *SetScriptState)(IActiveScript_t *, LONG);
    HRESULT (WINAPI *GetScriptState)(IActiveScript_t *, LONG *);
    HRESULT (WINAPI *Close)(IActiveScript_t *);
} IActiveScriptVtbl_t;
struct IActiveScript_t { const IActiveScriptVtbl_t *lpVtbl; };

typedef struct IActiveScriptParse_t IActiveScriptParse_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IActiveScriptParse_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IActiveScriptParse_t *);
    ULONG   (WINAPI *Release)(IActiveScriptParse_t *);
    HRESULT (WINAPI *InitNew)(IActiveScriptParse_t *);
    HRESULT (WINAPI *AddScriptlet)(IActiveScriptParse_t *, LPCOLESTR, LPCOLESTR, LPCOLESTR, LPCOLESTR, LPCOLESTR, LPCOLESTR, ULONG_PTR, ULONG, DWORD, BSTR *, EXCEPINFO *);
    HRESULT (WINAPI *ParseScriptText)(IActiveScriptParse_t *, LPCOLESTR, LPCOLESTR, IUnknown *, LPCOLESTR, ULONG_PTR, ULONG, DWORD, VARIANT *, EXCEPINFO *);
} IActiveScriptParseVtbl_t;
struct IActiveScriptParse_t { const IActiveScriptParseVtbl_t *lpVtbl; };

static void test_ascii_case_apis(void)
{
    /* 2a. WMI: mixed-case namespace, language, WQL query & property name */
    IWbemLocator *loc = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_WbemLocator, NULL, CLSCTX_INPROC_SERVER,
                                  &IID_IWbemLocator, (void **)&loc);
    CHECK(hr == S_OK && loc != NULL, "CoCreateInstance WbemLocator hr=0x%08lx", (unsigned long)hr);
    if (loc) {
        IWbemServices *svc = NULL;
        BSTR ns = SysAllocString(L"rOoT\\cImV2");
        hr = IWbemLocator_ConnectServer(loc, ns, NULL, NULL, NULL, 0, NULL, NULL, &svc);
        SysFreeString(ns);
        CHECK(hr == S_OK && svc != NULL, "WMI ConnectServer mixed-case hr=0x%08lx", (unsigned long)hr);
        if (svc) {
            IEnumWbemClassObject *en = NULL;
            BSTR lang = SysAllocString(L"wQl");
            BSTR q = SysAllocString(L"sElEcT CaPtIoN fRoM wIn32_OpErAtInGsYsTeM");
            hr = IWbemServices_ExecQuery(svc, lang, q, WBEM_FLAG_FORWARD_ONLY, NULL, &en);
            SysFreeString(lang);
            SysFreeString(q);
            CHECK(hr == S_OK && en != NULL, "WMI ExecQuery mixed-case hr=0x%08lx", (unsigned long)hr);
            if (en) {
                IWbemClassObject *obj = NULL;
                ULONG ret = 0;
                hr = IEnumWbemClassObject_Next(en, 5000, 1, &obj, &ret);
                CHECK(hr == S_OK && ret == 1 && obj != NULL, "WMI Next hr=0x%08lx", (unsigned long)hr);
                if (obj) {
                    VARIANT v;
                    VariantInit(&v);
                    hr = IWbemClassObject_Get(obj, L"cApTiOn", 0, &v, NULL, NULL);
                    CHECK(hr == S_OK && v.vt == VT_BSTR && v.bstrVal && v.bstrVal[0] != 0,
                          "WMI Get mixed-case Caption hr=0x%08lx vt=%u", (unsigned long)hr, (unsigned)v.vt);
                    VariantClear(&v);
                    IWbemClassObject_Release(obj);
                }
                IEnumWbemClassObject_Release(en);
            }
            IWbemServices_Release(svc);
        }
        IWbemLocator_Release(loc);
    }

    /* 2b. odbccp32: mixed-case ODBCINST.INI filename & key lookup */
    HMODULE hodbc = LoadLibraryA("odbccp32.dll");
    CHECK(hodbc != NULL, "LoadLibrary odbccp32");
    if (hodbc) {
        typedef BOOL (WINAPI *pWrProfW)(LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR);
        typedef int  (WINAPI *pRdProfW)(LPCWSTR, LPCWSTR, LPCWSTR, LPWSTR, int, LPCWSTR);
        pWrProfW wrW = (pWrProfW)GetProcAddress(hodbc, "SQLWritePrivateProfileStringW");
        pRdProfW rdW = (pRdProfW)GetProcAddress(hodbc, "SQLGetPrivateProfileStringW");
        CHECK(wrW && rdW, "odbccp32 profile exports missing");
        if (wrW && rdW) {
            CHECK(wrW(L"Wave1260Drv", L"TestKey", L"Val1260", L"oDbCiNsT.iNi") == TRUE,
                  "SQLWritePrivateProfileStringW mixed-case");
            WCHAR out[64] = {0};
            int n = rdW(L"Wave1260Drv", L"tEsTkEy", L"", out, 64, L"ODBCINST.INI");
            CHECK(n > 0 && wcscmp(out, L"Val1260") == 0, "SQLGetPrivateProfileStringW mixed-case got=%ls", out);
            wrW(L"Wave1260Drv", NULL, NULL, L"ODBCINST.INI");
        }
        FreeLibrary(hodbc);
    }

    /* 2c. dplay: IDirectPlay8Address mixed-case URL component names */
    static const CLSID CLSID_DP8Addr_ = { 0x934a9523u, 0xa3cau, 0x4bc5u, { 0xad,0xa0,0xd6,0xd9,0x5d,0x97,0x94,0x21 } };
    static const IID IID_DP8Addr_     = { 0x83783300u, 0x4063u, 0x4c8au, { 0x9d,0xb3,0x82,0x83,0x0a,0x7f,0xeb,0x31 } };
    DP8Addr_ *addr = NULL;
    hr = CoCreateInstance(&CLSID_DP8Addr_, NULL, CLSCTX_INPROC_SERVER, &IID_DP8Addr_, (void **)&addr);
    CHECK(hr == S_OK && addr != NULL, "CoCreateInstance DirectPlay8Address hr=0x%08lx", (unsigned long)hr);
    if (addr) {
        char url[] = "x-directplay:/HoStNaMe=TestHost1260;PoRt=5432";
        hr = addr->lpVtbl->BuildFromURLA(addr, url);
        CHECK(hr == S_OK, "DP8Address::BuildFromURLA hr=0x%08lx", (unsigned long)hr);
        WCHAR host[64] = {0};
        DWORD sz = sizeof(host), ty = 0;
        hr = addr->lpVtbl->GetComponentByName(addr, L"hostname", host, &sz, &ty);
        CHECK(hr == S_OK && wcscmp(host, L"TestHost1260") == 0,
              "DP8Address::GetComponentByName hr=0x%08lx host=%ls", (unsigned long)hr, host);
        addr->lpVtbl->Release(addr);
    }

    /* 2d. p2_web_script_classes (VBScript): case-insensitive builtins & InStr text compare */
    static const CLSID CLSID_VBScript_   = { 0xB54F3741u, 0x5B07u, 0x11CFu, { 0xA4,0xB0,0x00,0xAA,0x00,0x4A,0x55,0xE8 } };
    static const IID IID_IActiveScript_  = { 0xBB1A2AE1u, 0xA4F9u, 0x11CFu, { 0x8F,0x20,0x00,0x80,0x5F,0x2C,0xD0,0x64 } };
#ifdef _WIN64
    static const IID IID_IActiveScriptParse_ = { 0xC7EF7658u, 0xE1EEu, 0x480Eu, { 0x97,0xEA,0xD5,0x2C,0xB4,0xD7,0x6D,0x17 } };
#else
    static const IID IID_IActiveScriptParse_ = { 0xBB1A2AE2u, 0xA4F9u, 0x11CFu, { 0x8F,0x20,0x00,0x80,0x5F,0x2C,0xD0,0x64 } };
#endif
    IActiveScript_t *as = NULL;
    hr = CoCreateInstance(&CLSID_VBScript_, NULL, CLSCTX_INPROC_SERVER, &IID_IActiveScript_, (void **)&as);
    CHECK(hr == S_OK && as != NULL, "CoCreateInstance VBScript hr=0x%08lx", (unsigned long)hr);
    if (as) {
        IActiveScriptParse_t *asp = NULL;
        hr = as->lpVtbl->QueryInterface(as, &IID_IActiveScriptParse_, (void **)&asp);
        CHECK(hr == S_OK && asp != NULL, "QI IActiveScriptParse hr=0x%08lx", (unsigned long)hr);
        if (asp) {
            CHECK(asp->lpVtbl->InitNew(asp) == S_OK, "VBScript InitNew");
            VARIANT res;
            VariantInit(&res);
            hr = asp->lpVtbl->ParseScriptText(asp, L"LCase(\"HeLLo\") & \"_\" & CStr(InStr(1, \"AbCdEf\", \"cDe\", 1))",
                                              NULL, NULL, NULL, 0, 0, 0x20 /* SCRIPTTEXT_ISEXPRESSION */, &res, NULL);
            CHECK(hr == S_OK && res.vt == VT_BSTR && res.bstrVal && wcscmp(res.bstrVal, L"hello_3") == 0,
                  "VBScript case-insensitive eval hr=0x%08lx vt=%u", (unsigned long)hr, (unsigned)res.vt);
            VariantClear(&res);
            asp->lpVtbl->Release(asp);
        }
        as->lpVtbl->Close(as);
        as->lpVtbl->Release(as);
    }
}

/* ---- 3. src/util/endian.h unaligned LE/BE binary parsing & serialization ---- */
static void test_endian_codecs(void)
{
    WCHAR tmpdir[MAX_PATH] = {0};
    DWORD n = GetTempPathW(MAX_PATH, tmpdir);
    CHECK(n > 0 && n < MAX_PATH - 40, "GetTempPathW");
    if (!n) return;

    /* 3a. CFB (ole32 StgCreateDocfile / StgOpenStorage): FAT + MiniFAT LE16/32/64 round-trip */
    WCHAR cfb_path[MAX_PATH];
    swprintf(cfb_path, MAX_PATH, L"%swave1260_%lu.stg", tmpdir, (unsigned long)GetCurrentProcessId());
    IStorage *stg = NULL;
    HRESULT hr = StgCreateDocfile(cfb_path, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &stg);
    CHECK(hr == S_OK && stg != NULL, "StgCreateDocfile hr=0x%08lx", (unsigned long)hr);
    if (stg) {
        uint8_t big_in[5000], small_in[32];
        for (size_t i = 0; i < sizeof(big_in); i++) big_in[i] = (uint8_t)((i * 37u + 13u) & 0xFFu);
        for (size_t i = 0; i < sizeof(small_in); i++) small_in[i] = (uint8_t)(0xA0u + i);

        IStream *s1 = NULL, *s2 = NULL;
        ULONG wr = 0;
        CHECK(IStorage_CreateStream(stg, L"BigStream", STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &s1) == S_OK, "CreateStream Big");
        CHECK(IStorage_CreateStream(stg, L"TinyStream", STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &s2) == S_OK, "CreateStream Tiny");
        if (s1) { CHECK(IStream_Write(s1, big_in, sizeof(big_in), &wr) == S_OK && wr == sizeof(big_in), "Write Big"); IStream_Release(s1); }
        if (s2) { CHECK(IStream_Write(s2, small_in, sizeof(small_in), &wr) == S_OK && wr == sizeof(small_in), "Write Tiny"); IStream_Release(s2); }
        CHECK(IStorage_Commit(stg, STGC_DEFAULT) == S_OK, "IStorage Commit");
        IStorage_Release(stg);
        stg = NULL;

        hr = StgOpenStorage(cfb_path, NULL, STGM_READ | STGM_SHARE_DENY_WRITE, NULL, 0, &stg);
        CHECK(hr == S_OK && stg != NULL, "StgOpenStorage hr=0x%08lx", (unsigned long)hr);
        if (stg) {
            uint8_t big_out[5000] = {0}, small_out[32] = {0};
            ULONG rd = 0;
            CHECK(IStorage_OpenStream(stg, L"BigStream", NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, 0, &s1) == S_OK, "OpenStream Big");
            CHECK(IStorage_OpenStream(stg, L"TinyStream", NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, 0, &s2) == S_OK, "OpenStream Tiny");
            if (s1) { CHECK(IStream_Read(s1, big_out, sizeof(big_out), &rd) == S_OK && rd == sizeof(big_out) && memcmp(big_in, big_out, sizeof(big_in)) == 0, "CFB Big round-trip"); IStream_Release(s1); }
            if (s2) { CHECK(IStream_Read(s2, small_out, sizeof(small_out), &rd) == S_OK && rd == sizeof(small_out) && memcmp(small_in, small_out, sizeof(small_in)) == 0, "CFB Tiny round-trip"); IStream_Release(s2); }
            IStorage_Release(stg);
        }
        DeleteFileW(cfb_path);
    }

    /* 3b. MSI DB (msi_db.cpp LE16/LE32 string pool & table serialization) */
    HMODULE hmsi = LoadLibraryA("msi.dll");
    if (hmsi) {
        typedef UINT (WINAPI *pOpenDbW)(const WCHAR *, const WCHAR *, DWORD *);
        typedef UINT (WINAPI *pOpenViewW)(DWORD, const WCHAR *, DWORD *);
        typedef UINT (WINAPI *pViewExec)(DWORD, DWORD);
        typedef UINT (WINAPI *pViewFetch)(DWORD, DWORD *);
        typedef UINT (WINAPI *pRecGetW)(DWORD, UINT, WCHAR *, DWORD *);
        typedef UINT (WINAPI *pDbCommit)(DWORD);
        typedef UINT (WINAPI *pCloseH)(DWORD);
        pOpenDbW openDb = (pOpenDbW)GetProcAddress(hmsi, "MsiOpenDatabaseW");
        pOpenViewW openView = (pOpenViewW)GetProcAddress(hmsi, "MsiDatabaseOpenViewW");
        pViewExec viewExec = (pViewExec)GetProcAddress(hmsi, "MsiViewExecute");
        pViewFetch viewFetch = (pViewFetch)GetProcAddress(hmsi, "MsiViewFetch");
        pRecGetW recGet = (pRecGetW)GetProcAddress(hmsi, "MsiRecordGetStringW");
        pDbCommit dbCommit = (pDbCommit)GetProcAddress(hmsi, "MsiDatabaseCommit");
        pCloseH closeH = (pCloseH)GetProcAddress(hmsi, "MsiCloseHandle");
        CHECK(openDb && openView && viewExec && viewFetch && recGet && dbCommit && closeH, "msi db exports");
        if (openDb && openView && viewExec && viewFetch && recGet && dbCommit && closeH) {
            WCHAR msi_path[MAX_PATH];
            swprintf(msi_path, MAX_PATH, L"%swave1260_%lu.msi", tmpdir, (unsigned long)GetCurrentProcessId());
            DWORD db = 0, v = 0, rec = 0;
            CHECK(openDb(msi_path, (const WCHAR *)(ULONG_PTR)3 /* MSIDBOPEN_CREATE */, &db) == 0 && db, "MsiOpenDatabaseW create");
            if (db) {
                CHECK(openView(db, L"CREATE TABLE `K` (`Id` CHAR(32) NOT NULL, `Val` CHAR(64) PRIMARY KEY `Id`)", &v) == 0 && viewExec(v, 0) == 0, "MSI CREATE TABLE");
                if (v) { closeH(v); v = 0; }
                CHECK(openView(db, L"INSERT INTO `K` (`Id`, `Val`) VALUES ('k1', 'Wave1260LE')", &v) == 0 && viewExec(v, 0) == 0, "MSI INSERT");
                if (v) { closeH(v); v = 0; }
                CHECK(dbCommit(db) == 0, "MsiDatabaseCommit");
                closeH(db); db = 0;
            }
            CHECK(openDb(msi_path, (const WCHAR *)(ULONG_PTR)0 /* MSIDBOPEN_READONLY */, &db) == 0 && db, "MsiOpenDatabaseW reopen");
            if (db) {
                if (openView(db, L"SELECT `Val` FROM `K` WHERE `Id`='k1'", &v) == 0) {
                    if (viewExec(v, 0) == 0 && viewFetch(v, &rec) == 0 && rec) {
                        WCHAR got[64] = {0};
                        DWORD gl = 64;
                        CHECK(recGet(rec, 1, got, &gl) == 0 && wcscmp(got, L"Wave1260LE") == 0, "MSI SELECT got=%ls", got);
                        closeH(rec);
                    } else {
                        CHECK(0, "MSI SELECT fetch failed");
                    }
                    closeH(v);
                }
                closeH(db);
            }
            DeleteFileW(msi_path);
        }
        FreeLibrary(hmsi);
    }

    /* 3c. WIC PNG (BE32 chunks) + BMP (LE16/LE32 headers) encode -> decode round-trip */
    IWICImagingFactory *fac = NULL;
    hr = CoCreateInstance(&CLSID_WICImagingFactory, NULL, CLSCTX_INPROC_SERVER, &IID_IWICImagingFactory, (void **)&fac);
    CHECK(hr == S_OK && fac != NULL, "CoCreateInstance WICImagingFactory hr=0x%08lx", (unsigned long)hr);
    if (fac) {
        const GUID *containers[2] = { &GUID_ContainerFormatPng, &GUID_ContainerFormatBmp };
        const uint8_t src_px[16] = {
            0x11, 0x22, 0x33, 0xFF,  0x44, 0x55, 0x66, 0xFF,
            0x77, 0x88, 0x99, 0xFF,  0xAA, 0xBB, 0xCC, 0xFF,
        };
        for (int ci = 0; ci < 2; ci++) {
            IStream *mem = NULL;
            IWICBitmapEncoder *enc = NULL;
            IWICBitmapFrameEncode *fe = NULL;
            IWICBitmapDecoder *dec = NULL;
            IWICBitmapFrameDecode *fd = NULL;
            CHECK(CreateStreamOnHGlobal(NULL, TRUE, &mem) == S_OK && mem, "CreateStreamOnHGlobal");
            if (mem && IWICImagingFactory_CreateEncoder(fac, containers[ci], NULL, &enc) == S_OK && enc) {
                CHECK(IWICBitmapEncoder_Initialize(enc, mem, WICBitmapEncoderNoCache) == S_OK, "WIC enc init %d", ci);
                if (IWICBitmapEncoder_CreateNewFrame(enc, &fe, NULL) == S_OK && fe) {
                    WICPixelFormatGUID pf = GUID_WICPixelFormat32bppBGRA;
                    CHECK(IWICBitmapFrameEncode_Initialize(fe, NULL) == S_OK, "WIC fe init %d", ci);
                    CHECK(IWICBitmapFrameEncode_SetSize(fe, 2, 2) == S_OK, "WIC fe size %d", ci);
                    CHECK(IWICBitmapFrameEncode_SetPixelFormat(fe, &pf) == S_OK, "WIC fe pf %d", ci);
                    CHECK(IWICBitmapFrameEncode_WritePixels(fe, 2, 8, sizeof(src_px), (BYTE *)src_px) == S_OK, "WIC fe write %d", ci);
                    CHECK(IWICBitmapFrameEncode_Commit(fe) == S_OK, "WIC fe commit %d", ci);
                    IWICBitmapFrameEncode_Release(fe);
                }
                CHECK(IWICBitmapEncoder_Commit(enc) == S_OK, "WIC enc commit %d", ci);
                IWICBitmapEncoder_Release(enc);

                LARGE_INTEGER z = {{0}};
                IStream_Seek(mem, z, STREAM_SEEK_SET, NULL);
                if (IWICImagingFactory_CreateDecoderFromStream(fac, mem, NULL, WICDecodeMetadataCacheOnLoad, &dec) == S_OK && dec) {
                    if (IWICBitmapDecoder_GetFrame(dec, 0, &fd) == S_OK && fd) {
                        UINT w = 0, h = 0;
                        IWICBitmapFrameDecode_GetSize(fd, &w, &h);
                        uint8_t dst_px[16] = {0};
                        IWICFormatConverter *conv = NULL;
                        if (IWICImagingFactory_CreateFormatConverter(fac, &conv) == S_OK && conv) {
                            CHECK(IWICFormatConverter_Initialize(conv, (IWICBitmapSource *)fd, &GUID_WICPixelFormat32bppBGRA,
                                                                 WICBitmapDitherTypeNone, NULL, 0.0, WICBitmapPaletteTypeCustom) == S_OK,
                                  "WIC conv init %d", ci);
                            CHECK(IWICFormatConverter_CopyPixels(conv, NULL, 8, sizeof(dst_px), dst_px) == S_OK, "WIC copy %d", ci);
                            IWICFormatConverter_Release(conv);
                        }
                        CHECK(w == 2 && h == 2 && memcmp(src_px, dst_px, sizeof(src_px)) == 0,
                              "WIC round-trip mismatch format=%d (%ux%u)", ci, w, h);
                        IWICBitmapFrameDecode_Release(fd);
                    } else {
                        CHECK(0, "WIC GetFrame %d", ci);
                    }
                    IWICBitmapDecoder_Release(dec);
                } else {
                    CHECK(0, "WIC CreateDecoderFromStream %d", ci);
                }
            } else {
                CHECK(0, "WIC CreateEncoder %d", ci);
            }
            if (mem) IStream_Release(mem);
        }
        IWICImagingFactory_Release(fac);
    }

    /* 3d. imagehlp: MapAndLoad / UnMapAndLoad on our own PE binary (LE16/32/64 header parsing) */
    HMODULE himg = LoadLibraryA("imagehlp.dll");
    CHECK(himg != NULL, "LoadLibrary imagehlp");
    if (himg) {
        typedef struct {
            char *ModuleName;
            HANDLE hFile;
            unsigned char *MappedAddress;
            IMAGE_NT_HEADERS *FileHeader;
            IMAGE_SECTION_HEADER *LastRvaSection;
            ULONG NumberOfSections;
            IMAGE_SECTION_HEADER *Sections;
            ULONG Characteristics;
            BOOLEAN fSystemImage;
            BOOLEAN fDOSImage;
            BOOLEAN fReadOnly;
            UCHAR Version;
            LIST_ENTRY Links;
            ULONG SizeOfImage;
        } LOADED_IMAGE_;
        typedef BOOL (WINAPI *pMapLoad)(const char *, const char *, LOADED_IMAGE_ *, BOOL, BOOL);
        typedef BOOL (WINAPI *pUnmapLoad)(LOADED_IMAGE_ *);
        pMapLoad mapLoad = (pMapLoad)GetProcAddress(himg, "MapAndLoad");
        pUnmapLoad unmapLoad = (pUnmapLoad)GetProcAddress(himg, "UnMapAndLoad");
        CHECK(mapLoad && unmapLoad, "imagehlp MapAndLoad/UnMapAndLoad missing");
        if (mapLoad && unmapLoad) {
            char self_path[MAX_PATH] = {0};
            DWORD sl = GetModuleFileNameA(NULL, self_path, MAX_PATH);
            CHECK(sl > 0, "GetModuleFileNameA");
            LOADED_IMAGE_ li;
            memset(&li, 0, sizeof(li));
            CHECK(mapLoad(self_path, NULL, &li, FALSE, TRUE) == TRUE &&
                  li.MappedAddress != NULL && li.FileHeader != NULL &&
                  li.NumberOfSections > 0 && li.SizeOfImage > 0,
                  "MapAndLoad self PE failed");
            if (li.MappedAddress) CHECK(unmapLoad(&li) == TRUE, "UnMapAndLoad");
        }
        FreeLibrary(himg);
    }
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%08lx", (unsigned long)hr);

    test_probes_and_strconv();
    test_ascii_case_apis();
    test_endian_codecs();

    CoUninitialize();
    if (g_fail) {
        printf("WAVE_1260_UNIFY_UTIL_POLISH FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("WAVE_1260_UNIFY_UTIL_POLISH OK\n");
    return 0;
}
