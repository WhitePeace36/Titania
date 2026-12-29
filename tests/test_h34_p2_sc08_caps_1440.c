/*
 * Bug Hunt 34 P2 H34-SC-08 regression test:
 * Verifies removal of artificial size/count/length caps (with overflow/OOM/probe safety) across:
 *   1. src/urlmon.cpp     : URLMoniker IPersistStream::Save/Load > 0x40000 (256 KiB) + bogus huge cb EOF
 *   2. src/licensing.cpp  : SL* > 16 MiB blobs (SLInstallLicense, SLGetLicenseFileId, SLGetLicense,
 *                           SLInstallProofOfPurchase/SLGetPKeyId, SLSet/GetGenuineInformation,
 *                           SLSetAuthenticationData/SLGetAuthenticationResult, SLInstall/GetSAMLicense,
 *                           SLDepositStoreToken, SLpGetGenuineBlob, SLpDepositDownlevelGenuineTicket,
 *                           SLCallServer) + bad-pointer/NULL guards
 *   3. src/ktm.cpp        : Set/GetEnlistmentRecoveryInformation > 16 MiB + NULL/NOACCESS guards
 *   4. src/msdmo.cpp      : MoInitMediaType > 256 MiB (i386 & x64) + 0xFFFFFFFF OOM guard on i386
 *   5. src/dx8vb.cpp      : VB_AddStringToBuffer/VB_GetStringFromBuffer > (1<<22) WCHARs + corrupt length guard
 *   6. src/crypt_asn1.cpp : CryptRegisterDefaultOIDFunction/GetDefaultOIDDllList/GetDefaultOIDFunctionAddress/
 *                           UnregisterDefaultOIDFunction/RegisterOIDFunction > 1024-WCHAR DLL path + guard-page check
 *   7. src/tapi32.cpp     : lineGenerateTone, lineMonitorTones, lineSetMediaControl > 0x10000 + overflow guards
 *   8. src/webauthn.cpp   : WebAuthNAuthenticatorMakeCredential & GetAssertion > 1 MiB clientDataJSON
 *                           (streaming hash) + NOACCESS/0-len guards
 *   9. src/toolbar.cpp    : TB_SAVERESTOREW round-trip + large restore (> 65536 buttons cap removed)
 *  10. src/credman.cpp    : CredWriteW/CredReadW/CredDeleteW file-backend round-trip (updated reader::w/b)
 */
#define COBJMACROS
#include <windows.h>
#include <commctrl.h>
#include <objbase.h>
#include <oleauto.h>
#include <wincred.h>
#include <wincrypt.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

static void *g_noaccess = NULL;

/* ============================================================================
 * 1. urlmon.cpp: URLMoniker IPersistStream::Save / Load > 0x40000 (256 KiB)
 * ============================================================================ */
typedef struct FakeTruncStream {
    const void *lpVtbl;
    LONG refs;
    DWORD pos;
    DWORD fake_cb;
} FakeTruncStream;

static HRESULT WINAPI ft_qi(void *self, const GUID *riid, void **ppv)
{
    (void)riid;
    *ppv = self;
    ((FakeTruncStream *)self)->refs++;
    return S_OK;
}
static ULONG WINAPI ft_addref(void *self) { return (ULONG)++((FakeTruncStream *)self)->refs; }
static ULONG WINAPI ft_release(void *self) { return (ULONG)--((FakeTruncStream *)self)->refs; }
static HRESULT WINAPI ft_read(void *self, void *pv, ULONG cb, ULONG *pcbRead)
{
    FakeTruncStream *s = (FakeTruncStream *)self;
    if (s->pos == 0 && cb >= 4) {
        memcpy(pv, &s->fake_cb, 4);
        s->pos = 4;
        if (pcbRead) *pcbRead = 4;
        return S_OK;
    }
    if (pcbRead) *pcbRead = 0;
    return S_FALSE;
}
static HRESULT WINAPI ft_write(void *self, const void *pv, ULONG cb, ULONG *pcbWritten)
{ (void)self; (void)pv; (void)cb; (void)pcbWritten; return E_NOTIMPL; }

static void *g_ft_vtbl[5] = { (void *)ft_qi, (void *)ft_addref, (void *)ft_release, (void *)ft_read, (void *)ft_write };

static void test_urlmon(void)
{
    HMODULE hUrl = LoadLibraryA("urlmon.dll");
    HMODULE hOle = LoadLibraryA("ole32.dll");
    CHECK(hUrl && hOle, "load urlmon/ole32");
    if (!hUrl || !hOle) return;

    typedef HRESULT (WINAPI *fn_CreateURLMonikerEx)(IMoniker *, LPCWSTR, IMoniker **, DWORD);
    typedef HRESULT (WINAPI *fn_CreateStreamOnHGlobal)(HGLOBAL, BOOL, IStream **);
    fn_CreateURLMonikerEx pCreate = (fn_CreateURLMonikerEx)(void *)GetProcAddress(hUrl, "CreateURLMonikerEx");
    fn_CreateStreamOnHGlobal pStream = (fn_CreateStreamOnHGlobal)(void *)GetProcAddress(hOle, "CreateStreamOnHGlobal");
    CHECK(pCreate && pStream, "urlmon/ole32 exports");
    if (!pCreate || !pStream) return;

    /* 150,000 WCHARs -> 300,002 bytes serialized (> 0x40000 = 262,144 old cap) */
    const size_t body_chars = 150000;
    const WCHAR prefix[] = L"data:text/plain;charset=utf-8,";
    const size_t pref_len = wcslen(prefix);
    const size_t total_len = pref_len + body_chars;
    WCHAR *big_url = (WCHAR *)HeapAlloc(GetProcessHeap(), 0, (total_len + 1) * sizeof(WCHAR));
    CHECK(big_url != NULL, "alloc big_url");
    if (!big_url) return;
    memcpy(big_url, prefix, pref_len * sizeof(WCHAR));
    for (size_t i = 0; i < body_chars; i++) big_url[pref_len + i] = (WCHAR)(L'A' + (i % 26));
    big_url[total_len] = 0;

    IMoniker *mk1 = NULL, *mk2 = NULL;
    HRESULT hr = pCreate(NULL, big_url, &mk1, 1 /* URL_MK_UNIFORM */);
    CHECK(hr == S_OK && mk1 != NULL, "CreateURLMonikerEx >256KiB hr=0x%08lx", (unsigned long)hr);
    if (mk1) {
        IStream *stm = NULL;
        hr = pStream(NULL, TRUE, &stm);
        CHECK(hr == S_OK && stm != NULL, "CreateStreamOnHGlobal hr=0x%08lx", (unsigned long)hr);
        if (stm) {
            hr = IPersistStream_Save((IPersistStream *)mk1, stm, TRUE);
            CHECK(hr == S_OK, "URLMoniker::Save >256KiB hr=0x%08lx", (unsigned long)hr);
            LARGE_INTEGER zero = { { 0, 0 } };
            IStream_Seek(stm, zero, STREAM_SEEK_SET, NULL);

            hr = pCreate(NULL, L"http://example.invalid/", &mk2, 1);
            CHECK(hr == S_OK && mk2 != NULL, "CreateURLMonikerEx dst hr=0x%08lx", (unsigned long)hr);
            if (mk2) {
                hr = IPersistStream_Load((IPersistStream *)mk2, stm);
                CHECK(hr == S_OK, "URLMoniker::Load >256KiB hr=0x%08lx", (unsigned long)hr);
                LPWSTR disp = NULL;
                hr = IMoniker_GetDisplayName(mk2, NULL, NULL, &disp);
                CHECK(hr == S_OK && disp != NULL && wcslen(disp) == total_len &&
                      disp[pref_len] == L'A' && disp[total_len - 1] == big_url[total_len - 1],
                      "URLMoniker round-trip >256KiB hr=0x%08lx len=%lu",
                      (unsigned long)hr, disp ? (unsigned long)wcslen(disp) : 0ul);
                if (disp) CoTaskMemFree(disp);

                /* Streaming EOF safety: bogus 1 GiB header on empty stream must fail STG_E_READFAULT without OOM */
                FakeTruncStream fts = { g_ft_vtbl, 1, 0, 0x40000000u };
                hr = IPersistStream_Load((IPersistStream *)mk2, (IStream *)&fts);
                CHECK(hr == STG_E_READFAULT, "URLMoniker::Load bogus 1 GiB EOF hr=0x%08lx", (unsigned long)hr);
                IMoniker_Release(mk2);
            }
            IStream_Release(stm);
        }
        IMoniker_Release(mk1);
    }
    HeapFree(GetProcessHeap(), 0, big_url);
}

/* ============================================================================
 * 2. licensing.cpp: SL* > 16 MiB blobs (SL_MAX_BLOB_BYTES removed)
 * ============================================================================ */
static void test_licensing(void)
{
    HMODULE hslc = LoadLibraryA("slc.dll");
    HMODULE hsppc = LoadLibraryA("sppc.dll");
    CHECK(hslc && hsppc, "load slc/sppc");
    if (!hslc || !hsppc) return;

    typedef void *HSLC_;
    typedef GUID SLID_;
    typedef HRESULT (WINAPI *pSLOpen_t)(HSLC_ *);
    typedef HRESULT (WINAPI *pSLClose_t)(HSLC_);
    typedef HRESULT (WINAPI *pSLInstallLicense_t)(HSLC_, UINT, const BYTE *, SLID_ *);
    typedef HRESULT (WINAPI *pSLUninstallLicense_t)(HSLC_, const SLID_ *);
    typedef HRESULT (WINAPI *pSLGetLicense_t)(HSLC_, const SLID_ *, UINT *, BYTE **);
    typedef HRESULT (WINAPI *pSLGetLicenseFileId_t)(HSLC_, UINT, const BYTE *, SLID_ *);
    typedef HRESULT (WINAPI *pSLInstallPKey_t)(HSLC_, LPCWSTR, LPCWSTR, UINT, const BYTE *, SLID_ *);
    typedef HRESULT (WINAPI *pSLUninstallPKey_t)(HSLC_, const SLID_ *);
    typedef HRESULT (WINAPI *pSLGetPKeyId_t)(HSLC_, LPCWSTR, LPCWSTR, UINT, const BYTE *, SLID_ *);
    typedef HRESULT (WINAPI *pSLGetPKeyInfo_t)(HSLC_, const SLID_ *, LPCWSTR, DWORD *, UINT *, BYTE **);
    typedef HRESULT (WINAPI *pSLSetGen_t)(const SLID_ *, LPCWSTR, DWORD, UINT, const BYTE *);
    typedef HRESULT (WINAPI *pSLGetGen_t)(const SLID_ *, LPCWSTR, DWORD *, UINT *, BYTE **);
    typedef HRESULT (WINAPI *pSLSetAuth_t)(HSLC_, UINT, const BYTE *);
    typedef HRESULT (WINAPI *pSLGetAuth_t)(HSLC_, UINT *, BYTE **);
    typedef HRESULT (WINAPI *pSLDepositToken_t)(HSLC_, UINT, const BYTE *);
    typedef HRESULT (WINAPI *pSLInstallSAM_t)(const SLID_ *, UINT, const BYTE *);
    typedef HRESULT (WINAPI *pSLGetSAM_t)(const SLID_ *, UINT *, BYTE **);
    typedef HRESULT (WINAPI *pSLUninstallSAM_t)(const SLID_ *);
    typedef HRESULT (WINAPI *pSLCallServer_t)(HSLC_, DWORD, UINT, const BYTE *, UINT *, BYTE **);
    typedef HRESULT (WINAPI *pSLpGenBlob_t)(const SLID_ *, DWORD, const BYTE *, UINT, UINT *, BYTE **);
    typedef HRESULT (WINAPI *pSLpTicket_t)(const BYTE *, UINT);

    pSLOpen_t pOpen = (pSLOpen_t)(void *)GetProcAddress(hsppc, "SLOpen");
    pSLClose_t pClose = (pSLClose_t)(void *)GetProcAddress(hsppc, "SLClose");
    pSLInstallLicense_t pInstLic = (pSLInstallLicense_t)(void *)GetProcAddress(hslc, "SLInstallLicense");
    pSLUninstallLicense_t pUninstLic = (pSLUninstallLicense_t)(void *)GetProcAddress(hslc, "SLUninstallLicense");
    pSLGetLicense_t pGetLic = (pSLGetLicense_t)(void *)GetProcAddress(hslc, "SLGetLicense");
    pSLGetLicenseFileId_t pGetLicId = (pSLGetLicenseFileId_t)(void *)GetProcAddress(hslc, "SLGetLicenseFileId");
    pSLInstallPKey_t pInstPKey = (pSLInstallPKey_t)(void *)GetProcAddress(hslc, "SLInstallProofOfPurchase");
    pSLUninstallPKey_t pUninstPKey = (pSLUninstallPKey_t)(void *)GetProcAddress(hslc, "SLUninstallProofOfPurchase");
    pSLGetPKeyId_t pGetPKeyId = (pSLGetPKeyId_t)(void *)GetProcAddress(hslc, "SLGetPKeyId");
    pSLGetPKeyInfo_t pGetPKeyInfo = (pSLGetPKeyInfo_t)(void *)GetProcAddress(hslc, "SLGetPKeyInformation");
    pSLSetGen_t pSetGen = (pSLSetGen_t)(void *)GetProcAddress(hsppc, "SLSetGenuineInformation");
    pSLGetGen_t pGetGen = (pSLGetGen_t)(void *)GetProcAddress(hsppc, "SLGetGenuineInformation");
    pSLSetAuth_t pSetAuth = (pSLSetAuth_t)(void *)GetProcAddress(hsppc, "SLSetAuthenticationData");
    pSLGetAuth_t pGetAuth = (pSLGetAuth_t)(void *)GetProcAddress(hsppc, "SLGetAuthenticationResult");
    pSLDepositToken_t pDepTok = (pSLDepositToken_t)(void *)GetProcAddress(hsppc, "SLDepositStoreToken");
    pSLInstallSAM_t pInstSam = (pSLInstallSAM_t)(void *)GetProcAddress(hslc, "SLInstallSAMLicense");
    pSLGetSAM_t pGetSam = (pSLGetSAM_t)(void *)GetProcAddress(hslc, "SLGetSAMLicense");
    pSLUninstallSAM_t pUninstSam = (pSLUninstallSAM_t)(void *)GetProcAddress(hslc, "SLUninstallSAMLicense");
    pSLCallServer_t pCallSrv = (pSLCallServer_t)(void *)GetProcAddress(hsppc, "SLCallServer");
    pSLpGenBlob_t pGenBlob = (pSLpGenBlob_t)(void *)GetProcAddress(hsppc, "SLpGetGenuineBlob");
    pSLpTicket_t pTicket = (pSLpTicket_t)(void *)GetProcAddress(hsppc, "SLpDepositDownlevelGenuineTicket");

    CHECK(pOpen && pClose && pInstLic && pUninstLic && pGetLic && pGetLicId && pInstPKey && pUninstPKey &&
          pGetPKeyId && pGetPKeyInfo && pSetGen && pGetGen && pSetAuth && pGetAuth && pDepTok && pInstSam && pGetSam &&
          pUninstSam && pCallSrv && pGenBlob && pTicket, "slc/sppc exports");
    if (!pOpen || !pClose || !pInstLic || !pUninstLic || !pGetLic || !pGetLicId || !pInstPKey || !pUninstPKey ||
        !pGetPKeyId || !pGetPKeyInfo || !pSetGen || !pGetGen || !pSetAuth || !pGetAuth || !pDepTok || !pInstSam || !pGetSam ||
        !pUninstSam || !pCallSrv || !pGenBlob || !pTicket) return;

    HSLC_ h = NULL;
    CHECK(pOpen(&h) == S_OK && h != NULL, "SLOpen");
    if (!h) return;

    const UINT big_sz = (16u << 20) + 4096u;
    BYTE *blob = (BYTE *)VirtualAlloc(NULL, big_sz, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(blob != NULL, "VirtualAlloc >16 MiB for licensing");
    if (blob) {
        blob[0] = 0x3C;
        blob[big_sz - 1] = 0x3E;

        /* License install / fileId / get / uninstall */
        SLID_ lid1 = {0}, lid2 = {0};
        CHECK(pInstLic(h, big_sz, blob, &lid1) == S_OK, "SLInstallLicense >16 MiB");
        CHECK(pGetLicId(h, big_sz, blob, &lid2) == S_OK && memcmp(&lid1, &lid2, sizeof(lid1)) == 0,
              "SLGetLicenseFileId >16 MiB");
        UINT out_sz = 0;
        BYTE *out_buf = NULL;
        CHECK(pGetLic(h, &lid1, &out_sz, &out_buf) == S_OK && out_sz == big_sz && out_buf &&
              out_buf[0] == 0x3C && out_buf[big_sz - 1] == 0x3E, "SLGetLicense >16 MiB");
        if (out_buf) LocalFree(out_buf);
        CHECK(pUninstLic(h, &lid1) == S_OK, "SLUninstallLicense");

        /* Proof of purchase >16 MiB specific data */
        SLID_ pk1 = {0}, pk2 = {0};
        CHECK(pInstPKey(h, L"msft:rm/algorithm/pkey/2009", L"H34SC-08000-00001-00002-00003", big_sz, blob, &pk1) == S_OK,
              "SLInstallProofOfPurchase >16 MiB");
        CHECK(pGetPKeyId(h, L"msft:rm/algorithm/pkey/2009", L"H34SC-08000-00001-00002-00003", big_sz, blob, &pk2) == S_OK &&
              memcmp(&pk1, &pk2, sizeof(pk1)) == 0, "SLGetPKeyId >16 MiB");
        DWORD pk_dt = 0;
        out_sz = 0; out_buf = NULL;
        CHECK(pGetPKeyInfo(h, &pk1, L"PartialProductKey", &pk_dt, &out_sz, &out_buf) == S_OK && out_buf &&
              wcscmp((const WCHAR *)out_buf, L"00003") == 0, "SLGetPKeyInformation(PartialProductKey) on >16 MiB entry");
        if (out_buf) LocalFree(out_buf);
        out_sz = 0; out_buf = NULL;
        CHECK(pGetPKeyInfo(h, &pk1, L"Algorithm", &pk_dt, &out_sz, &out_buf) == S_OK && out_buf &&
              wcscmp((const WCHAR *)out_buf, L"msft:rm/algorithm/pkey/2009") == 0, "SLGetPKeyInformation(Algorithm) on >16 MiB entry");
        if (out_buf) LocalFree(out_buf);
        CHECK(pUninstPKey(h, &pk1) == S_OK, "SLUninstallProofOfPurchase");

        /* Genuine info >16 MiB */
        SLID_ app = { 0x14403408, 0x0001, 0x0002, { 1, 2, 3, 4, 5, 6, 7, 8 } };
        CHECK(pSetGen(&app, L"H34BigGen", 3, big_sz, blob) == S_OK, "SLSetGenuineInformation >16 MiB");
        DWORD dt = 0;
        out_sz = 0; out_buf = NULL;
        CHECK(pGetGen(&app, L"H34BigGen", &dt, &out_sz, &out_buf) == S_OK && out_sz == big_sz && out_buf &&
              out_buf[0] == 0x3C && out_buf[big_sz - 1] == 0x3E, "SLGetGenuineInformation >16 MiB");
        if (out_buf) LocalFree(out_buf);
        CHECK(pSetGen(&app, L"H34BigGen", 3, 0, NULL) == S_OK, "SLSetGenuineInformation shrink cleanup");

        /* Auth data >16 MiB */
        CHECK(pSetAuth(h, big_sz, blob) == S_OK, "SLSetAuthenticationData >16 MiB");
        out_sz = 0; out_buf = NULL;
        CHECK(pGetAuth(h, &out_sz, &out_buf) == S_OK && out_sz == big_sz && out_buf &&
              out_buf[0] == 0x3C && out_buf[big_sz - 1] == 0x3E, "SLGetAuthenticationResult >16 MiB");
        if (out_buf) LocalFree(out_buf);
        CHECK(pSetAuth(h, 0, NULL) == S_OK, "SLSetAuthenticationData shrink cleanup");

        /* SAM license >16 MiB */
        CHECK(pInstSam(&app, big_sz, blob) == S_OK, "SLInstallSAMLicense >16 MiB");
        out_sz = 0; out_buf = NULL;
        CHECK(pGetSam(&app, &out_sz, &out_buf) == S_OK && out_sz == big_sz && out_buf &&
              out_buf[0] == 0x3C && out_buf[big_sz - 1] == 0x3E, "SLGetSAMLicense >16 MiB");
        if (out_buf) LocalFree(out_buf);
        CHECK(pUninstSam(&app) == S_OK, "SLUninstallSAMLicense");

        /* Store token, genuine blob challenge, downlevel ticket, CallServer >16 MiB */
        CHECK(pDepTok(h, big_sz, blob) == S_OK, "SLDepositStoreToken >16 MiB");
        CHECK(pTicket(blob, big_sz) == S_OK, "SLpDepositDownlevelGenuineTicket >16 MiB");
        SLID_ win_app = { 0x55c92734, 0xd682, 0x4d71, { 0x98, 0x3e, 0xd6, 0xec, 0x3f, 0x16, 0x05, 0x9f } };
        out_sz = 0; out_buf = NULL;
        CHECK(pGenBlob(&win_app, 0, blob, big_sz, &out_sz, &out_buf) == S_OK && out_sz == 32 && out_buf,
              "SLpGetGenuineBlob >16 MiB challenge");
        if (out_buf) LocalFree(out_buf);
        out_sz = 0; out_buf = NULL;
        CHECK(pCallSrv(h, 0, big_sz, blob, &out_sz, &out_buf) == E_NOTIMPL, "SLCallServer >16 MiB -> E_NOTIMPL");

        /* NULL/NOACCESS error precedence still enforced */
        CHECK(pInstLic(h, big_sz, NULL, &lid1) == E_INVALIDARG, "SLInstallLicense NULL -> E_INVALIDARG");
        CHECK(pInstLic(h, 64, (const BYTE *)g_noaccess, &lid1) == E_POINTER, "SLInstallLicense NOACCESS -> E_POINTER");

        VirtualFree(blob, 0, MEM_RELEASE);
    }
    pClose(h);
}

/* ============================================================================
 * 3. ktm.cpp: SetEnlistmentRecoveryInformation > 16 MiB
 * ============================================================================ */
static void test_ktm(void)
{
    HMODULE hKtm = LoadLibraryA("ktmw32.dll");
    CHECK(hKtm != NULL, "load ktmw32.dll");
    if (!hKtm) return;

    typedef HANDLE (WINAPI *pCreateTM_t)(void *, LPWSTR, ULONG, ULONG);
    typedef HANDLE (WINAPI *pCreateRM_t)(void *, LPGUID, DWORD, HANDLE, LPWSTR);
    typedef HANDLE (WINAPI *pCreateTx_t)(void *, LPGUID, DWORD, DWORD, DWORD, DWORD, LPWSTR);
    typedef HANDLE (WINAPI *pCreateEn_t)(void *, HANDLE, HANDLE, DWORD, DWORD, PVOID);
    typedef BOOL   (WINAPI *pSetRec_t)(HANDLE, ULONG, PVOID);
    typedef BOOL   (WINAPI *pGetRec_t)(HANDLE, ULONG, PVOID, PULONG);

    pCreateTM_t pTM = (pCreateTM_t)(void *)GetProcAddress(hKtm, "CreateTransactionManager");
    pCreateRM_t pRM = (pCreateRM_t)(void *)GetProcAddress(hKtm, "CreateResourceManager");
    pCreateTx_t pTx = (pCreateTx_t)(void *)GetProcAddress(hKtm, "CreateTransaction");
    pCreateEn_t pEn = (pCreateEn_t)(void *)GetProcAddress(hKtm, "CreateEnlistment");
    pSetRec_t pSet = (pSetRec_t)(void *)GetProcAddress(hKtm, "SetEnlistmentRecoveryInformation");
    pGetRec_t pGet = (pGetRec_t)(void *)GetProcAddress(hKtm, "GetEnlistmentRecoveryInformation");
    CHECK(pTM && pRM && pTx && pEn && pSet && pGet, "ktmw32 exports");
    if (!pTM || !pRM || !pTx || !pEn || !pSet || !pGet) return;

    HANDLE hTM = pTM(NULL, NULL, 1, 0);
    GUID rmg = { 0x14403408, 0xAAAA, 0xBBBB, { 1, 2, 3, 4, 5, 6, 7, 8 } };
    HANDLE hRM = pRM(NULL, &rmg, 1, hTM, (LPWSTR)L"h34_sc08_rm");
    HANDLE hTx = pTx(NULL, NULL, 0, 0, 0, 0, (LPWSTR)L"h34_sc08_tx");
    HANDLE hEn = pEn(NULL, hRM, hTx, 0x0Fu, 0, (void *)(uintptr_t)0x1234);
    CHECK(hEn != INVALID_HANDLE_VALUE, "CreateEnlistment");
    if (hEn != INVALID_HANDLE_VALUE) {
        const ULONG sz = (16u << 20) + 8192u;
        BYTE *in = (BYTE *)VirtualAlloc(NULL, sz, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        BYTE *out = (BYTE *)VirtualAlloc(NULL, sz, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        CHECK(in && out, "VirtualAlloc >16 MiB for KTM");
        if (in && out) {
            in[0] = 0xDE;
            in[sz - 1] = 0xAD;
            CHECK(pSet(hEn, sz, in), "SetEnlistmentRecoveryInformation >16 MiB (gle=%lu)", (unsigned long)GetLastError());
            ULONG used = 0;
            CHECK(pGet(hEn, sz, out, &used) && used == sz && out[0] == 0xDE && out[sz - 1] == 0xAD,
                  "GetEnlistmentRecoveryInformation >16 MiB (used=%lu)", (unsigned long)used);
            CHECK(!pSet(hEn, sz, NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "KTM NULL buf -> INVALID_PARAMETER");
            CHECK(!pSet(hEn, sz, g_noaccess) && GetLastError() == ERROR_INVALID_PARAMETER, "KTM NOACCESS -> INVALID_PARAMETER");
        }
        if (in) VirtualFree(in, 0, MEM_RELEASE);
        if (out) VirtualFree(out, 0, MEM_RELEASE);
        CloseHandle(hEn);
    }
    if (hTx != INVALID_HANDLE_VALUE) CloseHandle(hTx);
    if (hRM != INVALID_HANDLE_VALUE) CloseHandle(hRM);
    if (hTM != INVALID_HANDLE_VALUE) CloseHandle(hTM);
}

/* ============================================================================
 * 4. msdmo.cpp: MoInitMediaType > 256 MiB (artificial !TT_64 256 MiB cap removed)
 * ============================================================================ */
typedef struct {
    GUID majortype;
    GUID subtype;
    BOOL bFixedSizeSamples;
    BOOL bTemporalCompression;
    ULONG lSampleSize;
    GUID formattype;
    IUnknown *pUnk;
    ULONG cbFormat;
    BYTE *pbFormat;
} DMO_MT_;

static void test_msdmo(void)
{
    HMODULE hDmo = LoadLibraryA("msdmo.dll");
    CHECK(hDmo != NULL, "load msdmo.dll");
    if (!hDmo) return;

    typedef HRESULT (WINAPI *pInit_t)(DMO_MT_ *, DWORD);
    typedef HRESULT (WINAPI *pFree_t)(DMO_MT_ *);
    pInit_t pInit = (pInit_t)(void *)GetProcAddress(hDmo, "MoInitMediaType");
    pFree_t pFree = (pFree_t)(void *)GetProcAddress(hDmo, "MoFreeMediaType");
    CHECK(pInit && pFree, "msdmo exports");
    if (!pInit || !pFree) return;

    /* 260 MiB exceeds the old 256 MiB !TT_64 cap */
    const DWORD sz = 260u << 20;
    DMO_MT_ mt;
    memset(&mt, 0, sizeof(mt));
    HRESULT hr = pInit(&mt, sz);
    CHECK(hr == S_OK && mt.pbFormat != NULL && mt.cbFormat == sz,
          "MoInitMediaType(260 MiB) hr=0x%08lx cb=%lu", (unsigned long)hr, (unsigned long)mt.cbFormat);
    if (hr == S_OK && mt.pbFormat) {
        mt.pbFormat[0] = 0x11;
        mt.pbFormat[sz - 1] = 0x22;
        CHECK(mt.pbFormat[0] == 0x11 && mt.pbFormat[sz - 1] == 0x22, "MoInitMediaType(260 MiB) rw");
        pFree(&mt);
    }

#if !defined(_WIN64)
    memset(&mt, 0, sizeof(mt));
    hr = pInit(&mt, 0xFFFFFFFFu);
    CHECK(hr == E_OUTOFMEMORY, "MoInitMediaType(0xFFFFFFFF) on i386 -> E_OUTOFMEMORY (got 0x%08lx)", (unsigned long)hr);
#endif
}

/* ============================================================================
 * 5. dx8vb.cpp: VB_GetStringFromBuffer > (1 << 22) WCHARs
 * ============================================================================ */
static void test_dx8vb(void)
{
    HMODULE hDx = LoadLibraryA("dx8vb.dll");
    CHECK(hDx != NULL, "load dx8vb.dll");
    if (!hDx) return;

    typedef HRESULT (WINAPI *pAddStr_t)(SAFEARRAY **, BSTR, LONG *);
    typedef HRESULT (WINAPI *pGetStr_t)(SAFEARRAY **, LONG *, BSTR *);
    pAddStr_t pAddStr = (pAddStr_t)(void *)GetProcAddress(hDx, "VB_AddStringToBuffer");
    pGetStr_t pGetStr = (pGetStr_t)(void *)GetProcAddress(hDx, "VB_GetStringFromBuffer");
    CHECK(pAddStr && pGetStr, "dx8vb exports");
    if (!pAddStr || !pGetStr) return;

    /* (1 << 22) + 64 = 4,194,368 WCHARs (~8 MiB), exceeding old 1<<22 cap */
    const ULONG chars = (1u << 22) + 64u;
    BSTR in = SysAllocStringLen(NULL, chars);
    CHECK(in != NULL, "SysAllocStringLen > 1<<22");
    if (in) {
        in[0] = L'H';
        in[chars - 1] = L'8';
        SAFEARRAY *sa = NULL;
        LONG woff = 0, roff = 0;
        HRESULT hr = pAddStr(&sa, in, &woff);
        CHECK(hr == S_OK && sa != NULL && woff == (LONG)(4u + chars * 2u),
              "VB_AddStringToBuffer >1<<22 hr=0x%08lx woff=%ld", (unsigned long)hr, (long)woff);
        if (hr == S_OK && sa) {
            BSTR out = NULL;
            hr = pGetStr(&sa, &roff, &out);
            CHECK(hr == S_OK && out != NULL && SysStringLen(out) == chars &&
                  out[0] == L'H' && out[chars - 1] == L'8' && roff == woff,
                  "VB_GetStringFromBuffer >1<<22 hr=0x%08lx len=%lu",
                  (unsigned long)hr, out ? (unsigned long)SysStringLen(out) : 0ul);
            if (out) SysFreeString(out);

            /* Corrupt length larger than remaining buffer -> E_INVALIDARG without allocation */
            void *pv = NULL;
            if (SafeArrayAccessData(sa, &pv) == S_OK && pv) {
                ULONG bogus = 0x7FFFFFFFu;
                memcpy(pv, &bogus, sizeof(bogus));
                SafeArrayUnaccessData(sa);
                LONG bad_off = 0;
                BSTR bad_out = NULL;
                hr = pGetStr(&sa, &bad_off, &bad_out);
                CHECK(hr == E_INVALIDARG && bad_out == NULL && bad_off == 0,
                      "VB_GetStringFromBuffer bogus huge len hr=0x%08lx off=%ld", (unsigned long)hr, (long)bad_off);
            }
            SafeArrayDestroy(sa);
        }
        SysFreeString(in);
    }
}

/* ============================================================================
 * 6. crypt_asn1.cpp: > 1024-WCHAR DLL path in OID function registration/query
 * ============================================================================ */
static void test_crypt_asn1(void)
{
    HMODULE hCr = LoadLibraryA("crypt32.dll");
    CHECK(hCr != NULL, "load crypt32.dll");
    if (!hCr) return;

    typedef HCRYPTOIDFUNCSET (WINAPI *pInitSet_t)(LPCSTR, DWORD);
    typedef BOOL (WINAPI *pRegDef_t)(DWORD, LPCSTR, DWORD, LPCWSTR);
    typedef BOOL (WINAPI *pUnregDef_t)(DWORD, LPCSTR, LPCWSTR);
    typedef BOOL (WINAPI *pGetDefList_t)(HCRYPTOIDFUNCSET, DWORD, LPWSTR, DWORD *);
    typedef BOOL (WINAPI *pGetDefAddr_t)(HCRYPTOIDFUNCSET, DWORD, LPCWSTR, DWORD, void **, HCRYPTOIDFUNCADDR *);
    typedef BOOL (WINAPI *pRegFn_t)(DWORD, LPCSTR, LPCSTR, LPCWSTR, LPCSTR);
    typedef BOOL (WINAPI *pUnregFn_t)(DWORD, LPCSTR, LPCSTR);

    pInitSet_t pInitSet = (pInitSet_t)(void *)GetProcAddress(hCr, "CryptInitOIDFunctionSet");
    pRegDef_t pRegDef = (pRegDef_t)(void *)GetProcAddress(hCr, "CryptRegisterDefaultOIDFunction");
    pUnregDef_t pUnregDef = (pUnregDef_t)(void *)GetProcAddress(hCr, "CryptUnregisterDefaultOIDFunction");
    pGetDefList_t pGetDefList = (pGetDefList_t)(void *)GetProcAddress(hCr, "CryptGetDefaultOIDDllList");
    pGetDefAddr_t pGetDefAddr = (pGetDefAddr_t)(void *)GetProcAddress(hCr, "CryptGetDefaultOIDFunctionAddress");
    pRegFn_t pRegFn = (pRegFn_t)(void *)GetProcAddress(hCr, "CryptRegisterOIDFunction");
    pUnregFn_t pUnregFn = (pUnregFn_t)(void *)GetProcAddress(hCr, "CryptUnregisterOIDFunction");
    CHECK(pInitSet && pRegDef && pUnregDef && pGetDefList && pGetDefAddr && pRegFn && pUnregFn, "crypt32 OID exports");
    if (!pInitSet || !pRegDef || !pUnregDef || !pGetDefList || !pGetDefAddr || !pRegFn || !pUnregFn) return;

    /* 1200-WCHAR DLL path (> old 1024-WCHAR cap) */
    WCHAR long_dll[1220];
    const WCHAR *pref = L"Z:\\nonexistent_h34_sc08\\";
    size_t pos = wcslen(pref);
    memcpy(long_dll, pref, pos * sizeof(WCHAR));
    while (pos < 1190) {
        long_dll[pos++] = (WCHAR)(L'a' + (pos % 26));
        if (pos % 40 == 0 && pos < 1185) long_dll[pos++] = L'\\';
    }
    wcscpy(long_dll + pos, L"h34.dll");
    size_t dlen = wcslen(long_dll);
    CHECK(dlen > 1024, "long_dll len=%lu > 1024", (unsigned long)dlen);

    const char *fname = "H34SC08DefFunc";
    CHECK(pRegDef(X509_ASN_ENCODING, fname, 0, long_dll), "CryptRegisterDefaultOIDFunction >1024W (gle=%lu)", (unsigned long)GetLastError());

    HCRYPTOIDFUNCSET set = pInitSet(fname, 0);
    CHECK(set != NULL, "CryptInitOIDFunctionSet");
    if (set) {
        DWORD need = 0;
        CHECK(pGetDefList(set, X509_ASN_ENCODING, NULL, &need) && need > dlen + 1, "CryptGetDefaultOIDDllList size=%lu", (unsigned long)need);
        WCHAR *list = (WCHAR *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, need * sizeof(WCHAR));
        if (list) {
            CHECK(pGetDefList(set, X509_ASN_ENCODING, list, &need) && wcscmp(list, long_dll) == 0,
                  "CryptGetDefaultOIDDllList matches >1024W path");
            HeapFree(GetProcessHeap(), 0, list);
        }

        /* Explicit >1024W dll to CryptGetDefaultOIDFunctionAddress -> ERROR_FILE_NOT_FOUND (not E_INVALIDARG) */
        void *fn_out = NULL;
        HCRYPTOIDFUNCADDR ha = NULL;
        SetLastError(0);
        BOOL ok = pGetDefAddr(set, X509_ASN_ENCODING, long_dll, 0, &fn_out, &ha);
        CHECK(!ok && GetLastError() == ERROR_FILE_NOT_FOUND,
              "CryptGetDefaultOIDFunctionAddress >1024W -> FILE_NOT_FOUND (gle=0x%lx)", (unsigned long)GetLastError());
    }

    CHECK(pUnregDef(X509_ASN_ENCODING, fname, long_dll), "CryptUnregisterDefaultOIDFunction >1024W");
    CHECK(pRegFn(X509_ASN_ENCODING, "H34SC08OidFn", "1.2.3.4.3408", long_dll, "MyEntry"),
          "CryptRegisterOIDFunction >1024W (gle=%lu)", (unsigned long)GetLastError());
    CHECK(pUnregFn(X509_ASN_ENCODING, "H34SC08OidFn", "1.2.3.4.3408"), "CryptUnregisterOIDFunction");
}

/* ============================================================================
 * 7. tapi32.cpp: > 0x10000 counts + overflow guards
 * ============================================================================ */
static void test_tapi32(void)
{
    HMODULE hTapi = LoadLibraryA("tapi32.dll");
    CHECK(hTapi != NULL, "load tapi32.dll");
    if (!hTapi) return;

    typedef LONG (WINAPI *pGenTone_t)(DWORD, DWORD, DWORD, DWORD, void *);
    typedef LONG (WINAPI *pMonTones_t)(DWORD, void *, DWORD);
    typedef LONG (WINAPI *pSetMC_t)(DWORD, DWORD, DWORD, DWORD, void *, DWORD, void *, DWORD, void *, DWORD, void *, DWORD);

    pGenTone_t pGenTone = (pGenTone_t)(void *)GetProcAddress(hTapi, "lineGenerateTone");
    pMonTones_t pMonTones = (pMonTones_t)(void *)GetProcAddress(hTapi, "lineMonitorTones");
    pSetMC_t pSetMC = (pSetMC_t)(void *)GetProcAddress(hTapi, "lineSetMediaControl");
    CHECK(pGenTone && pMonTones && pSetMC, "tapi32 exports");
    if (!pGenTone || !pMonTones || !pSetMC) return;

    const DWORD n = 0x10001u; /* > old 0x10000u cap */
    const DWORD LINEERR_OPERATIONFAILED = 0x80000048u;
    const DWORD LINEERR_INVALPOINTER    = 0x80000035u;
    const DWORD LINEERR_UNINITIALIZED   = 0x80000050u;
    const DWORD LINEERR_INVALCALLHANDLE = 0x80000018u;
    const DWORD LINEERR_INVALLINEHANDLE = 0x8000002Bu;

    DWORD r = (DWORD)pGenTone(0, 0, 0, n, NULL);
    CHECK(r == LINEERR_UNINITIALIZED || r == LINEERR_INVALCALLHANDLE,
          "lineGenerateTone(0x10001) -> 0x%08lx (not OPERATIONFAILED)", (unsigned long)r);
    CHECK((DWORD)pGenTone(0, 0, 0, 0x40000000u, NULL) == LINEERR_OPERATIONFAILED,
          "lineGenerateTone(0x40000000) overflow -> OPERATIONFAILED");

    void *buf = VirtualAlloc(NULL, (size_t)n * 4u, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(buf != NULL, "VirtualAlloc tapi buf");
    if (buf) {
        r = (DWORD)pMonTones(0, buf, n);
        CHECK(r == LINEERR_UNINITIALIZED || r == LINEERR_INVALCALLHANDLE,
              "lineMonitorTones(0x10001) -> 0x%08lx (not INVALPOINTER)", (unsigned long)r);
        CHECK((DWORD)pMonTones(0, buf, 0x40000000u) == LINEERR_INVALPOINTER,
              "lineMonitorTones(0x40000000) overflow -> INVALPOINTER");

        r = (DWORD)pSetMC(0, 0, 0, 0, buf, n, NULL, 0, NULL, 0, NULL, 0);
        CHECK(r == LINEERR_UNINITIALIZED || r == LINEERR_INVALLINEHANDLE,
              "lineSetMediaControl(0x10001) -> 0x%08lx (not INVALPOINTER)", (unsigned long)r);
        CHECK((DWORD)pSetMC(0, 0, 0, 0, buf, 0x40000000u, NULL, 0, NULL, 0, NULL, 0) == LINEERR_INVALPOINTER,
              "lineSetMediaControl(0x40000000) overflow -> INVALPOINTER");

        VirtualFree(buf, 0, MEM_RELEASE);
    }
}

/* ============================================================================
 * 8. webauthn.cpp: > 1 MiB clientDataJSON (streaming hash, WA_MAX_CLIENT_DATA_LEN removed)
 * ============================================================================ */
typedef struct { DWORD dwVersion; LPCWSTR pwszId; LPCWSTR pwszName; LPCWSTR pwszIcon; } WA_RP_;
typedef struct { DWORD dwVersion; DWORD cbId; BYTE *pbId; LPCWSTR pwszName; LPCWSTR pwszIcon; LPCWSTR pwszDisplayName; } WA_USER_;
typedef struct { DWORD dwVersion; LPCWSTR pwszCredentialType; LONG lAlg; } WA_COSE_P_;
typedef struct { DWORD cCredentialParameters; WA_COSE_P_ *pCredentialParameters; } WA_COSE_PS_;
typedef struct { DWORD dwVersion; DWORD cbClientDataJSON; BYTE *pbClientDataJSON; LPCWSTR pwszHashAlgId; } WA_CD_;
typedef struct {
    DWORD dwVersion;
    DWORD dwTimeoutMilliseconds;
    struct { DWORD cCredentials; void *pCredentials; } CredentialList;
    struct { DWORD cExtensions; void *pExtensions; } Extensions;
    DWORD dwAuthenticatorAttachment;
    BOOL bRequireResidentKey;
    DWORD dwUserVerificationRequirement;
    DWORD dwAttestationConveyancePreference;
    DWORD dwFlags;
    GUID *pCancellationId;
} WA_MAKE_V2_;
typedef struct {
    DWORD dwVersion;
    DWORD dwTimeoutMilliseconds;
    struct { DWORD cCredentials; void *pCredentials; } CredentialList;
    struct { DWORD cExtensions; void *pExtensions; } Extensions;
    DWORD dwAuthenticatorAttachment;
    DWORD dwUserVerificationRequirement;
    DWORD dwFlags;
    LPCWSTR pwszU2fAppId;
    BOOL *pbU2fAppId;
    GUID *pCancellationId;
} WA_ASSERT_V3_;

static void test_webauthn(void)
{
    HMODULE hWa = LoadLibraryA("webauthn.dll");
    CHECK(hWa != NULL, "load webauthn.dll");
    if (!hWa) return;

    typedef HRESULT (WINAPI *pGetCid_t)(GUID *);
    typedef HRESULT (WINAPI *pCancel_t)(const GUID *);
    typedef HRESULT (WINAPI *pMake_t)(HWND, const WA_RP_ *, const WA_USER_ *, const WA_COSE_PS_ *, const WA_CD_ *, const WA_MAKE_V2_ *, void **);
    typedef HRESULT (WINAPI *pAssert_t)(HWND, LPCWSTR, const WA_CD_ *, const WA_ASSERT_V3_ *, void **);

    pGetCid_t pGetCid = (pGetCid_t)(void *)GetProcAddress(hWa, "WebAuthNGetCancellationId");
    pCancel_t pCancel = (pCancel_t)(void *)GetProcAddress(hWa, "WebAuthNCancelCurrentOperation");
    pMake_t pMake = (pMake_t)(void *)GetProcAddress(hWa, "WebAuthNAuthenticatorMakeCredential");
    pAssert_t pAssert = (pAssert_t)(void *)GetProcAddress(hWa, "WebAuthNAuthenticatorGetAssertion");
    CHECK(pGetCid && pCancel && pMake && pAssert, "webauthn exports");
    if (!pGetCid || !pCancel || !pMake || !pAssert) return;

    GUID cid = {0};
    CHECK(pGetCid(&cid) == S_OK && pCancel(&cid) == S_OK, "WebAuthN cancel setup");

    const DWORD big_len = (1u << 20) + 4096u; /* > 1 MiB old WA_MAX_CLIENT_DATA_LEN */
    BYTE *cd_buf = (BYTE *)VirtualAlloc(NULL, big_len, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(cd_buf != NULL, "VirtualAlloc >1 MiB clientDataJSON");
    if (cd_buf) {
        memset(cd_buf, ' ', big_len);
        const char *hdr = "{\"type\":\"webauthn.create\",\"challenge\":\"AAAA\",\"origin\":\"https://example.com\"}";
        memcpy(cd_buf, hdr, strlen(hdr));

        BYTE uid[4] = { 1, 2, 3, 4 };
        WA_RP_ rp = { 1, L"example.com", L"Example", NULL };
        WA_USER_ usr = { 1, sizeof(uid), uid, L"alice", NULL, L"Alice" };
        WA_COSE_P_ cp = { 1, L"public-key", -7 };
        WA_COSE_PS_ cps = { 1, &cp };
        WA_CD_ cd = { 1, big_len, cd_buf, L"SHA-256" };
        WA_MAKE_V2_ mopts;
        memset(&mopts, 0, sizeof(mopts));
        mopts.dwVersion = 2;
        mopts.pCancellationId = &cid;
        WA_ASSERT_V3_ aopts;
        memset(&aopts, 0, sizeof(aopts));
        aopts.dwVersion = 3;
        aopts.pCancellationId = &cid;

        HWND hw = GetDesktopWindow();
        void *out = NULL;
        HRESULT hr = pMake(hw, &rp, &usr, &cps, &cd, &mopts, &out);
        CHECK(hr == (HRESULT)0x80090036u /* NTE_USER_CANCELLED */,
              "WebAuthN MakeCredential >1 MiB clientDataJSON -> NTE_USER_CANCELLED (got 0x%08lx)", (unsigned long)hr);

        hr = pAssert(hw, L"example.com", &cd, &aopts, &out);
        CHECK(hr == (HRESULT)0x80090036u /* NTE_USER_CANCELLED */,
              "WebAuthN GetAssertion >1 MiB clientDataJSON -> NTE_USER_CANCELLED (got 0x%08lx)", (unsigned long)hr);

        /* Bad pointer & 0-len still rejected */
        cd.pbClientDataJSON = (BYTE *)g_noaccess;
        cd.cbClientDataJSON = 64;
        hr = pMake(hw, &rp, &usr, &cps, &cd, &mopts, &out);
        CHECK(hr == (HRESULT)0x800703E6u /* ERROR_NOACCESS */,
              "WebAuthN MakeCredential NOACCESS -> 0x800703E6 (got 0x%08lx)", (unsigned long)hr);
        cd.pbClientDataJSON = cd_buf;
        cd.cbClientDataJSON = 0;
        hr = pAssert(hw, L"example.com", &cd, &aopts, &out);
        CHECK(hr == (HRESULT)0x80090027u /* NTE_INVALID_PARAMETER */,
              "WebAuthN GetAssertion cb=0 -> NTE_INVALID_PARAMETER (got 0x%08lx)", (unsigned long)hr);

        VirtualFree(cd_buf, 0, MEM_RELEASE);
    }
}

/* ============================================================================
 * 9. toolbar.cpp: TB_SAVERESTOREW round-trip (caps removed)
 * ============================================================================ */
static void test_toolbar(void)
{
    InitCommonControls();
    HWND parent = CreateWindowExW(0, L"STATIC", L"tb_par", WS_OVERLAPPEDWINDOW, 0, 0, 200, 200, NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(parent != NULL, "create toolbar parent");
    if (!parent) return;

    HWND tb = CreateWindowExW(0, TOOLBARCLASSNAMEW, NULL, WS_CHILD | WS_VISIBLE, 0, 0, 200, 40, parent, (HMENU)101, GetModuleHandleW(NULL), NULL);
    CHECK(tb != NULL, "create ToolbarWindow32");
    if (tb) {
        SendMessageW(tb, TB_BUTTONSTRUCTSIZE, (WPARAM)sizeof(TBBUTTON), 0);
        TBBUTTON btns[3];
        memset(btns, 0, sizeof(btns));
        for (int i = 0; i < 3; i++) {
            btns[i].idCommand = 1000 + i;
            btns[i].fsState = TBSTATE_ENABLED;
            btns[i].fsStyle = BTNS_BUTTON;
        }
        CHECK(SendMessageW(tb, TB_ADDBUTTONSW, 3, (LPARAM)btns) != 0, "TB_ADDBUTTONSW");
        TBSAVEPARAMSW sp = { HKEY_CURRENT_USER, L"Software\\TitaniaTestH34SC08", L"TbState" };
        CHECK(SendMessageW(tb, TB_SAVERESTOREW, TRUE, (LPARAM)&sp) != 0, "TB_SAVERESTOREW save");
        CHECK(SendMessageW(tb, TB_SAVERESTOREW, FALSE, (LPARAM)&sp) != 0, "TB_SAVERESTOREW restore");
        CHECK(SendMessageW(tb, TB_BUTTONCOUNT, 0, 0) == 3, "TB_BUTTONCOUNT after restore");

        /* Restore > 65536 buttons (old 65536 artificial restore cap removed) */
        const DWORD big_cnt = 65540u;
        DWORD *ids = (DWORD *)VirtualAlloc(NULL, (size_t)big_cnt * sizeof(DWORD), MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        CHECK(ids != NULL, "VirtualAlloc 65540 toolbar button IDs");
        if (ids) {
            for (DWORD i = 0; i < big_cnt; i++) ids[i] = 10000u + i;
            HKEY hk = NULL;
            if (RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaTestH34SC08", 0, NULL, 0, KEY_WRITE, NULL, &hk, NULL) == 0 && hk) {
                CHECK(RegSetValueExW(hk, L"TbState", 0, REG_BINARY, (const BYTE *)ids, big_cnt * sizeof(DWORD)) == 0,
                      "RegSetValueExW 65540 toolbar IDs");
                RegCloseKey(hk);
                CHECK(SendMessageW(tb, TB_SAVERESTOREW, FALSE, (LPARAM)&sp) != 0, "TB_SAVERESTOREW restore 65540 buttons");
                LRESULT cnt = SendMessageW(tb, TB_BUTTONCOUNT, 0, 0);
                CHECK(cnt == (LRESULT)big_cnt, "TB_BUTTONCOUNT after 65540 restore = %ld (want %lu)", (long)cnt, (unsigned long)big_cnt);
            }
            VirtualFree(ids, 0, MEM_RELEASE);
        }
        RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\TitaniaTestH34SC08");
        DestroyWindow(tb);
    }
    DestroyWindow(parent);
}

/* ============================================================================
 * 10. credman.cpp: CredWriteW / CredReadW / CredDeleteW persistence round-trip
 * ============================================================================ */
static void test_credman(void)
{
    WCHAR target[512];
    const WCHAR *pref = L"TitaniaH34SC08Target_";
    wcscpy(target, pref);
    size_t pos = wcslen(target);
    while (pos < 400) target[pos++] = (WCHAR)(L'A' + (pos % 26));
    target[pos] = 0;

    BYTE secret[512];
    for (size_t i = 0; i < sizeof(secret); i++) secret[i] = (BYTE)(i ^ 0x5A);

    CREDENTIALW cred;
    memset(&cred, 0, sizeof(cred));
    cred.Type = CRED_TYPE_GENERIC;
    cred.TargetName = target;
    cred.CredentialBlobSize = sizeof(secret);
    cred.CredentialBlob = secret;
    cred.Persist = CRED_PERSIST_SESSION;
    cred.UserName = (LPWSTR)L"h34_user";

    CHECK(CredWriteW(&cred, 0), "CredWriteW (gle=%lu)", (unsigned long)GetLastError());
    PCREDENTIALW rd = NULL;
    CHECK(CredReadW(target, CRED_TYPE_GENERIC, 0, &rd) && rd != NULL, "CredReadW (gle=%lu)", (unsigned long)GetLastError());
    if (rd) {
        CHECK(rd->CredentialBlobSize == sizeof(secret) &&
              memcmp(rd->CredentialBlob, secret, sizeof(secret)) == 0 &&
              rd->UserName && wcscmp(rd->UserName, L"h34_user") == 0,
              "CredReadW data parity");
        CredFree(rd);
    }
    CHECK(CredDeleteW(target, CRED_TYPE_GENERIC, 0), "CredDeleteW");
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    g_noaccess = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
    CHECK(g_noaccess != NULL, "alloc PAGE_NOACCESS");
    if (g_noaccess) {
        test_urlmon();
        test_licensing();
        test_ktm();
        test_msdmo();
        test_dx8vb();
        test_crypt_asn1();
        test_tapi32();
        test_webauthn();
        test_toolbar();
        test_credman();
        VirtualFree(g_noaccess, 0, MEM_RELEASE);
    }
    CoUninitialize();
    if (g_fails) {
        printf("TEST_H34_P2_SC08_CAPS_1440 FAIL (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H34_P2_SC08_CAPS_1440 OK\n");
    return 0;
}
