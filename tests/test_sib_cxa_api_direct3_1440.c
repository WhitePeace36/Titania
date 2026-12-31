/*
 * Regression test for cached builtin lookup slots (TT_CACHED_FN / tt_cached_builtin)
 * across the 12 direct3 files:
 *   comctl32, cryptnet, rpcproxy, wldap32, session, cryptxml,
 *   security_access, msvcrt, p3_adsldpc, opcservices, tdh, usp10
 * Exercises cold-to-hot cached resolution, split-ternary branches, and concurrent access.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <io.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: %s (gle=%lu)\n", __LINE__, (msg), (unsigned long)GetLastError()); \
        g_fail++; \
    } \
} while (0)

/* 1. comctl32.cpp: SysDateTimePick32 (u32/g32/kernel32 cached slots) + TT_COMCTL_WRAP */
static void test_comctl32(void)
{
    HMODULE hcc = LoadLibraryA("comctl32.dll");
    CHECK(hcc != NULL, "load comctl32");
    if (!hcc) return;

    typedef struct { DWORD dwSize; DWORD dwICC; } ICCEX_;
    typedef BOOL (WINAPI *iccex_t)(const ICCEX_ *);
    iccex_t pInit = (iccex_t)GetProcAddress(hcc, "InitCommonControlsEx");
    CHECK(pInit != NULL, "InitCommonControlsEx");
    if (pInit) {
        ICCEX_ icc = { sizeof(icc), 0x00000100 /* ICC_DATE_CLASSES */ | 0x00000004 /* ICC_BAR_CLASSES */ };
        CHECK(pInit(&icc), "InitCommonControlsEx(DATE|BAR)");
    }

    for (int i = 0; i < 4; i++) {
        HWND hw = CreateWindowExW(0, L"SysDateTimePick32", L"", WS_POPUP, 0, 0, 120, 24, NULL, NULL, NULL, NULL);
        CHECK(hw != NULL, "CreateWindowExW SysDateTimePick32");
        if (hw) {
            SYSTEMTIME st;
            ZeroMemory(&st, sizeof(st));
            LRESULT r = SendMessageW(hw, 0x1001 /* DTM_GETSYSTEMTIME */, 0, (LPARAM)&st);
            CHECK(r == 0 && st.wYear >= 1970, "DTM_GETSYSTEMTIME");
            WCHAR txt[128] = {0};
            GetWindowTextW(hw, txt, 128);
            DestroyWindow(hw);
        }
    }

    /* TT_COMCTL_WRAP: ordinal #420 GetTextExtentPoint32Wrap */
    typedef BOOL (WINAPI *gtep_wrap_t)(HDC, LPCWSTR, int, SIZE *);
    gtep_wrap_t pGtep = (gtep_wrap_t)GetProcAddress(hcc, (LPCSTR)(ULONG_PTR)420);
    CHECK(pGtep != NULL, "comctl32 #420 GetTextExtentPoint32Wrap");
    if (pGtep) {
        HDC dc = CreateCompatibleDC(NULL);
        CHECK(dc != NULL, "CreateCompatibleDC");
        if (dc) {
            SIZE sz1 = {0, 0}, sz2 = {0, 0};
            CHECK(pGtep(dc, L"Hello", 5, &sz1), "GetTextExtentPoint32Wrap cold");
            CHECK(pGtep(dc, L"Hello", 5, &sz2), "GetTextExtentPoint32Wrap hot");
            CHECK(sz1.cx == sz2.cx && sz1.cy == sz2.cy, "GetTextExtentPoint32Wrap stable");
            DeleteDC(dc);
        }
    }
}

/* 2. cryptnet.cpp: CertVerifyCTLUsage + CryptRetrieveObjectByUrlW */
static void test_cryptnet(void)
{
    HMODULE hcn = LoadLibraryA("cryptnet.dll");
    CHECK(hcn != NULL, "load cryptnet");
    if (!hcn) return;

    typedef BOOL (WINAPI *vctl_t)(DWORD, DWORD, void *, const void *, DWORD, void *, void *);
    vctl_t pVctl = (vctl_t)GetProcAddress(hcn, "CertDllVerifyCTLUsage");
    CHECK(pVctl != NULL, "CertDllVerifyCTLUsage");
    if (pVctl) {
        DWORD status[8] = {0};
        status[0] = sizeof(status);
        /* Repeated calls exercise cached crypt32!CertVerifyCTLUsage slot cleanly */
        for (int i = 0; i < 3; i++)
            (void)pVctl(0x10001, 1, NULL, NULL, 0, NULL, status);
    }
}

/* 3. rpcproxy.cpp: NdrDllRegisterProxy (cached GetModuleFileNameW) */
static void test_rpcproxy(void)
{
    HMODULE hrpc = LoadLibraryA("rpcrt4.dll");
    CHECK(hrpc != NULL, "load rpcrt4");
    if (!hrpc) return;

    typedef HRESULT (WINAPI *reg_t)(HMODULE, const void **, const GUID *);
    reg_t pReg = (reg_t)GetProcAddress(hrpc, "NdrDllRegisterProxy");
    CHECK(pReg != NULL, "NdrDllRegisterProxy");
    if (pReg) {
        const void *empty_list[1] = { NULL };
        HMODULE self = GetModuleHandleW(NULL);
        for (int i = 0; i < 3; i++) {
            HRESULT hr = pReg(self, empty_list, NULL);
            CHECK(hr == E_NOINTERFACE, "NdrDllRegisterProxy empty -> E_NOINTERFACE");
        }
    }
}

/* 4. wldap32.cpp: ldap_initW / ldap_unbind */
static void test_wldap32(void)
{
    HMODULE hld = LoadLibraryA("wldap32.dll");
    CHECK(hld != NULL, "load wldap32");
    if (!hld) return;

    typedef void *(CDECL *init_t)(PWCHAR, ULONG);
    typedef ULONG (CDECL *unbind_t)(void *);
    init_t pInit = (init_t)GetProcAddress(hld, "ldap_initW");
    unbind_t pUnbind = (unbind_t)GetProcAddress(hld, "ldap_unbind");
    CHECK(pInit != NULL && pUnbind != NULL, "ldap_initW/ldap_unbind");
    if (pInit && pUnbind) {
        for (int i = 0; i < 3; i++) {
            void *ld = pInit(L"127.0.0.1", 389);
            CHECK(ld != NULL, "ldap_initW");
            if (ld) CHECK(pUnbind(ld) == 0, "ldap_unbind");
        }
    }
}

/* 5. session.cpp: WTSSendMessageA (cached MultiByteToWideChar + session==0 async path) */
static void test_session(void)
{
    HMODULE hwts = LoadLibraryA("wtsapi32.dll");
    CHECK(hwts != NULL, "load wtsapi32");
    if (!hwts) return;

    typedef BOOL (WINAPI *msg_a_t)(HANDLE, DWORD, LPSTR, DWORD, LPSTR, DWORD, DWORD, DWORD, DWORD *, BOOL);
    msg_a_t pMsgA = (msg_a_t)GetProcAddress(hwts, "WTSSendMessageA");
    CHECK(pMsgA != NULL, "WTSSendMessageA");
    if (pMsgA) {
        for (int i = 0; i < 3; i++) {
            DWORD resp = 0;
            BOOL ok = pMsgA(NULL, 0, "Title", 5, "Body", 4, 0, 0, &resp, FALSE);
            CHECK(ok && resp == 32001 /* IDASYNC */, "WTSSendMessageA session 0 IDASYNC");
        }
    }
}

/* 6. cryptxml.cpp: CryptXmlOpenToDecode / CryptXmlClose */
static void test_cryptxml(void)
{
    HMODULE hcx = LoadLibraryA("cryptxml.dll");
    CHECK(hcx != NULL, "load cryptxml");
    if (!hcx) return;

    typedef HRESULT (WINAPI *open_t)(const void *, DWORD, const void *, DWORD, const void *, void **);
    typedef HRESULT (WINAPI *close_t)(void *);
    open_t pOpen = (open_t)GetProcAddress(hcx, "CryptXmlOpenToDecode");
    close_t pClose = (close_t)GetProcAddress(hcx, "CryptXmlClose");
    CHECK(pOpen != NULL && pClose != NULL, "CryptXmlOpenToDecode/Close");
    if (pOpen && pClose) {
        static const char xml[] = "<root/>";
        struct { ULONG cbSize; DWORD dwCharset; const BYTE *pbData; ULONG cbData; } blob = {
            sizeof(blob), 1 /* UTF-8 */, (const BYTE *)xml, (ULONG)(sizeof(xml) - 1)
        };
        for (int i = 0; i < 3; i++) {
            void *h = NULL;
            HRESULT hr = pOpen(NULL, 0, NULL, 0, &blob, &h);
            if (SUCCEEDED(hr) && h) pClose(h);
        }
    }
}

/* 7. security_access.cpp: GetCurrentHwProfileW (cached RegGetValueW) + LogonUserW (cached GetComputerNameW) */
static void test_security_access(void)
{
    HMODULE hadv = LoadLibraryA("advapi32.dll");
    CHECK(hadv != NULL, "load advapi32");
    if (!hadv) return;

    typedef struct { DWORD dwDockInfo; WCHAR szHwProfileGuid[39]; WCHAR szHwProfileName[80]; } HWPW_;
    typedef BOOL (WINAPI *hwp_t)(HWPW_ *);
    hwp_t pHwp = (hwp_t)GetProcAddress(hadv, "GetCurrentHwProfileW");
    CHECK(pHwp != NULL, "GetCurrentHwProfileW");
    if (pHwp) {
        for (int i = 0; i < 3; i++) {
            HWPW_ info;
            ZeroMemory(&info, sizeof(info));
            CHECK(pHwp(&info), "GetCurrentHwProfileW");
            CHECK(info.szHwProfileGuid[0] != 0, "HwProfileGuid non-empty");
        }
    }

    typedef BOOL (WINAPI *logon_t)(LPCWSTR, LPCWSTR, LPCWSTR, DWORD, DWORD, HANDLE *);
    logon_t pLogon = (logon_t)GetProcAddress(hadv, "LogonUserW");
    CHECK(pLogon != NULL, "LogonUserW");
    if (pLogon) {
        for (int i = 0; i < 2; i++) {
            HANDLE tok = NULL;
            BOOL ok = pLogon(L"no_such_user_1440", L"NO_SUCH_DOM_1440", L"bad", 2, 0, &tok);
            CHECK(!ok && tok == NULL, "LogonUserW invalid domain fails");
        }
    }
}

/* 8. msvcrt.cpp: _wfullpath, _findfirst/_findclose, _getdrives, __threadid, __crtSleep/__crtGetShowWindowMode */
static void test_msvcrt(void)
{
    for (int i = 0; i < 4; i++) {
        WCHAR out[MAX_PATH] = {0};
        WCHAR *r = _wfullpath(out, L".", MAX_PATH);
        CHECK(r == out && out[0] != 0, "_wfullpath");

        struct _finddata_t fd;
        intptr_t fh = _findfirst("*", &fd);
        CHECK(fh != -1, "_findfirst");
        if (fh != -1) CHECK(_findclose(fh) == 0, "_findclose");
    }

    HMODULE hcrt = LoadLibraryA("msvcrt.dll");
    CHECK(hcrt != NULL, "load msvcrt");
    if (hcrt) {
        typedef ULONG (CDECL *u_fn)(void);
        u_fn pDrives = (u_fn)GetProcAddress(hcrt, "_getdrives");
        u_fn pTid = (u_fn)GetProcAddress(hcrt, "__threadid");
        CHECK(pDrives && pDrives() != 0, "msvcrt _getdrives");
        CHECK(pTid && pTid() == GetCurrentThreadId(), "msvcrt __threadid");
    }

    HMODULE h120 = LoadLibraryA("msvcr120.dll");
    if (h120) {
        typedef void (CDECL *crt_sleep_t)(DWORD);
        typedef WORD (CDECL *crt_swm_t)(void);
        crt_sleep_t pSleep = (crt_sleep_t)GetProcAddress(h120, "__crtSleep");
        crt_swm_t pSwm = (crt_swm_t)GetProcAddress(h120, "__crtGetShowWindowMode");
        if (pSleep) { pSleep(0); pSleep(0); }
        if (pSwm) { WORD m1 = pSwm(), m2 = pSwm(); CHECK(m1 == m2, "__crtGetShowWindowMode stable"); }
    }
}

/* 9. p3_adsldpc.cpp: AllocADsMem/ReallocADsMem/FreeADsMem, AllocADsStr/FreeADsStr, ADsEncode/DecodeBinaryData */
static void test_p3_adsldpc(void)
{
    HMODULE hads = LoadLibraryA("adsldpc.dll");
    CHECK(hads != NULL, "load adsldpc");
    if (!hads) return;

    typedef void *(WINAPI *alloc_m_t)(DWORD);
    typedef void *(WINAPI *realloc_m_t)(void *, DWORD, DWORD);
    typedef BOOL (WINAPI *free_m_t)(void *);
    typedef LPWSTR (WINAPI *alloc_s_t)(LPCWSTR);
    typedef BOOL (WINAPI *free_s_t)(LPWSTR);
    typedef HRESULT (WINAPI *enc_t)(const BYTE *, DWORD, LPWSTR *);
    typedef HRESULT (WINAPI *dec_t)(LPCWSTR, BYTE **, ULONG *);

    alloc_m_t pAllocM = (alloc_m_t)GetProcAddress(hads, "AllocADsMem");
    realloc_m_t pReallocM = (realloc_m_t)GetProcAddress(hads, "ReallocADsMem");
    free_m_t pFreeM = (free_m_t)GetProcAddress(hads, "FreeADsMem");
    alloc_s_t pAllocS = (alloc_s_t)GetProcAddress(hads, "AllocADsStr");
    free_s_t pFreeS = (free_s_t)GetProcAddress(hads, "FreeADsStr");
    enc_t pEnc = (enc_t)GetProcAddress(hads, "ADsEncodeBinaryData");
    dec_t pDec = (dec_t)GetProcAddress(hads, "ADsDecodeBinaryData");

    CHECK(pAllocM && pReallocM && pFreeM && pAllocS && pFreeS && pEnc && pDec, "adsldpc exports");
    if (!pAllocM || !pReallocM || !pFreeM || !pAllocS || !pFreeS || !pEnc || !pDec) return;

    for (int i = 0; i < 4; i++) {
        BYTE *m = (BYTE *)pAllocM(16);
        CHECK(m != NULL, "AllocADsMem");
        if (m) {
            m[0] = 0x5A;
            BYTE *m2 = (BYTE *)pReallocM(m, 16, 64);
            CHECK(m2 != NULL && m2[0] == 0x5A, "ReallocADsMem");
            CHECK(pFreeM(m2 ? m2 : m), "FreeADsMem");
        }
        LPWSTR s = pAllocS(L"adsldpc_cached");
        CHECK(s != NULL && wcscmp(s, L"adsldpc_cached") == 0, "AllocADsStr");
        if (s) CHECK(pFreeS(s), "FreeADsStr");

        const BYTE raw[4] = { 0xDE, 0xAD, 0xBE, 0xEF };
        LPWSTR enc = NULL;
        CHECK(SUCCEEDED(pEnc(raw, 4, &enc)) && enc != NULL, "ADsEncodeBinaryData");
        if (enc) {
            BYTE *dec = NULL;
            ULONG dlen = 0;
            CHECK(SUCCEEDED(pDec(enc, &dec, &dlen)) && dlen == 4 && memcmp(dec, raw, 4) == 0, "ADsDecodeBinaryData");
            if (dec) pFreeM(dec);
            pFreeM(enc);
        }
    }
}

/* 10. opcservices.cpp: IOpcFactory::CreatePackageRootUri + CreateStreamOnFile (Read/Write/Seek/SetSize/Stat) */
typedef struct IOpcFactoryVtbl_ {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *CreatePackageRootUri)(void *, void **);
    HRESULT (WINAPI *CreatePartUri)(void *, LPCWSTR, void **);
    HRESULT (WINAPI *CreateStreamOnFile)(void *, LPCWSTR, DWORD, void *, DWORD, IStream **);
} IOpcFactoryVtbl_;
typedef struct IOpcFactory_ { IOpcFactoryVtbl_ *lpVtbl; } IOpcFactory_;

static void test_opcservices(void)
{
    static const GUID CLSID_OpcFactory_ = { 0x6B2D6BA0, 0x9F3E, 0x4F27, { 0x92, 0x0B, 0x31, 0x3C, 0xC4, 0x26, 0xA3, 0x9E } };
    static const GUID IID_IOpcFactory_  = { 0x6D0B4446, 0xCD73, 0x4AB3, { 0x94, 0xF4, 0x8C, 0xCD, 0xF6, 0x11, 0x61, 0x54 } };

    CHECK(SUCCEEDED(CoInitializeEx(NULL, COINIT_MULTITHREADED)), "CoInitializeEx");
    IOpcFactory_ *fac = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_OpcFactory_, NULL, CLSCTX_INPROC_SERVER, &IID_IOpcFactory_, (void **)&fac);
    CHECK(SUCCEEDED(hr) && fac != NULL, "CoCreateInstance IOpcFactory");
    if (fac) {
        for (int i = 0; i < 3; i++) {
            IUnknown *uri = NULL;
            hr = fac->lpVtbl->CreatePackageRootUri(fac, (void **)&uri);
            CHECK(SUCCEEDED(hr) && uri != NULL, "CreatePackageRootUri");
            if (uri) uri->lpVtbl->Release(uri);
        }

        WCHAR dir[MAX_PATH], path[MAX_PATH];
        GetTempPathW(MAX_PATH, dir);
        GetTempFileNameW(dir, L"opc", 0, path);
        IStream *st = NULL;
        hr = fac->lpVtbl->CreateStreamOnFile(fac, path, 2 /* OPC_STREAM_IO_WRITE */, NULL, 0, &st);
        CHECK(SUCCEEDED(hr) && st != NULL, "CreateStreamOnFile(WRITE)");
        if (st) {
            const char msg[] = "opc-cached-stream";
            ULONG wr = 0;
            CHECK(SUCCEEDED(st->lpVtbl->Write(st, msg, (ULONG)sizeof(msg) - 1, &wr)) && wr == sizeof(msg) - 1, "IStream::Write");
            ULARGE_INTEGER sz; sz.QuadPart = 10;
            CHECK(SUCCEEDED(st->lpVtbl->SetSize(st, sz)), "IStream::SetSize");
            STATSTG stat;
            ZeroMemory(&stat, sizeof(stat));
            CHECK(SUCCEEDED(st->lpVtbl->Stat(st, &stat, STATFLAG_NONAME)) && stat.cbSize.QuadPart == 10, "IStream::Stat");
            LARGE_INTEGER zero; zero.QuadPart = 0;
            ULARGE_INTEGER pos;
            CHECK(SUCCEEDED(st->lpVtbl->Seek(st, zero, STREAM_SEEK_END, &pos)) && pos.QuadPart == 10, "IStream::Seek(END)");
            st->lpVtbl->Release(st);
        }
        IStream *rst = NULL;
        hr = fac->lpVtbl->CreateStreamOnFile(fac, path, 1 /* OPC_STREAM_IO_READ */, NULL, 0, &rst);
        CHECK(SUCCEEDED(hr) && rst != NULL, "CreateStreamOnFile(READ)");
        if (rst) {
            char buf[16] = {0};
            ULONG rd = 0;
            CHECK(SUCCEEDED(rst->lpVtbl->Read(rst, buf, 10, &rd)) && rd == 10 && memcmp(buf, "opc-cached", 10) == 0, "IStream::Read");
            rst->lpVtbl->Release(rst);
        }
        DeleteFileW(path);
        fac->lpVtbl->Release(fac);
    }
    CoUninitialize();
}

/* 11. tdh.cpp: TdhEnumerateProviders + TdhGetManifestEventInformation (registry lookup path) */
static void test_tdh(void)
{
    HMODULE htdh = LoadLibraryA("tdh.dll");
    CHECK(htdh != NULL, "load tdh");
    if (!htdh) return;

    typedef ULONG (WINAPI *enum_t)(void *, ULONG *);
    enum_t pEnum = (enum_t)GetProcAddress(htdh, "TdhEnumerateProviders");
    CHECK(pEnum != NULL, "TdhEnumerateProviders");
    if (pEnum) {
        for (int i = 0; i < 3; i++) {
            ULONG sz = 0;
            ULONG r = pEnum(NULL, &sz);
            CHECK(r == ERROR_INSUFFICIENT_BUFFER || r == ERROR_SUCCESS, "TdhEnumerateProviders size");
        }
    }
}

/* 12. usp10.cpp: ScriptRecordDigitSubstitution (both split-ternary branches + cached GetLocaleInfoW) + gdi_load */
typedef struct {
    DWORD NationalDigitLanguage : 16;
    DWORD TraditionalDigitLanguage : 16;
    DWORD DigitSubstitute : 8;
    DWORD dwReserved;
} SDS_;

static DWORD WINAPI usp10_worker(void *arg)
{
    HMODULE husp = (HMODULE)arg;
    typedef HRESULT (WINAPI *srds_t)(LCID, SDS_ *);
    srds_t pSrds = (srds_t)GetProcAddress(husp, "ScriptRecordDigitSubstitution");
    if (!pSrds) return 1;
    for (int i = 0; i < 16; i++) {
        SDS_ s1, s2, s3;
        if (FAILED(pSrds(LOCALE_USER_DEFAULT, &s1))) return 2;
        if (FAILED(pSrds(LOCALE_SYSTEM_DEFAULT, &s2))) return 3;
        if (FAILED(pSrds(0x0409, &s3))) return 4;
    }
    return 0;
}

static void test_usp10(void)
{
    HMODULE husp = LoadLibraryA("usp10.dll");
    CHECK(husp != NULL, "load usp10");
    if (!husp) return;

    HANDLE th[4];
    for (int i = 0; i < 4; i++) th[i] = CreateThread(NULL, 0, usp10_worker, husp, 0, NULL);
    WaitForMultipleObjects(4, th, TRUE, 10000);
    for (int i = 0; i < 4; i++) {
        DWORD ec = 99;
        GetExitCodeThread(th[i], &ec);
        CHECK(ec == 0, "usp10 concurrent ScriptRecordDigitSubstitution");
        CloseHandle(th[i]);
    }

    typedef HRESULT (WINAPI *sgfp_t)(HDC, void **, void *);
    typedef HRESULT (WINAPI *sfc_t)(void **);
    sgfp_t pSgfp = (sgfp_t)GetProcAddress(husp, "ScriptGetFontProperties");
    sfc_t pSfc = (sfc_t)GetProcAddress(husp, "ScriptFreeCache");
    CHECK(pSgfp && pSfc, "usp10 ScriptGetFontProperties/FreeCache");
    if (pSgfp && pSfc) {
        HDC dc = CreateCompatibleDC(NULL);
        if (dc) {
            void *sc = NULL;
            struct { int cBytes; WORD wgBlank, wgDefault, wgInvalid, wgKashida; int iKashidaWidth; } fp;
            ZeroMemory(&fp, sizeof(fp));
            fp.cBytes = sizeof(fp);
            CHECK(SUCCEEDED(pSgfp(dc, &sc, &fp)), "ScriptGetFontProperties (gdi_load)");
            pSfc(&sc);
            DeleteDC(dc);
        }
    }
}

int main(void)
{
    test_comctl32();
    test_cryptnet();
    test_rpcproxy();
    test_wldap32();
    test_session();
    test_cryptxml();
    test_security_access();
    test_msvcrt();
    test_p3_adsldpc();
    test_opcservices();
    test_tdh();
    test_usp10();

    if (g_fail) {
        fprintf(stderr, "TEST_SIB_CXA_API_DIRECT3_1440 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_SIB_CXA_API_DIRECT3_1440 OK\n");
    return 0;
}
