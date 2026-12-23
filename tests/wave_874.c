/*
 * Wave 874 regression test: Win11 26100 matrix OK->OK & OK->EXC parity across
 * combase, bcrypt, wsock32 + ws2_32_ws1, mspatcha, snmpapi, gdiplus, mf, version, lz32.
 */
#define _WIN32_WINNT 0x0A00
#include <winsock2.h>
#include <windows.h>
#include <winver.h>
#include <lzexpand.h>
#include <bcrypt.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int g_fails;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

static void *gpa(const char *dll, const char *fn)
{
    HMODULE m = LoadLibraryA(dll);
    return m ? (void *)GetProcAddress(m, fn) : NULL;
}

static void test_lz32(void)
{
    /* LZClose / LZRead / LZSeek invalid high handle preserves GLE */
    SetLastError(0x1234);
    LZClose(0x7f55aa55);
    CHECK(GetLastError() == 0x1234, "LZClose(bad_flags) preserved GLE=%lu", (unsigned long)GetLastError());

    char buf[16];
    SetLastError(0x1234);
    CHECK(LZRead(0x7f55aa55, buf, 4) == LZERROR_BADINHANDLE && GetLastError() == 0x1234,
          "LZRead(bad_flags) err=%lu", (unsigned long)GetLastError());

    SetLastError(0x1234);
    CHECK(LZSeek(0x7f55aa55, 0, 0) == LZERROR_BADINHANDLE && GetLastError() == 0x1234,
          "LZSeek(bad_flags) err=%lu", (unsigned long)GetLastError());
    CHECK(LZSeek(1, 0, 99) == LZERROR_BADINHANDLE && GetLastError() == 0x1234,
          "LZSeek(non-LZ bad origin) err=%lu", (unsigned long)GetLastError());

    /* GetExpandedNameA/W on NULL/empty */
    SetLastError(0);
    CHECK(GetExpandedNameA(NULL, NULL) == LZERROR_BADVALUE && GetLastError() == ERROR_INVALID_DATA,
          "GetExpandedNameA(NULL) gle=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(GetExpandedNameA((LPSTR)"", buf) == LZERROR_BADVALUE && GetLastError() == ERROR_INVALID_DATA,
          "GetExpandedNameA(empty) gle=%lu", (unsigned long)GetLastError());
    WCHAR wbuf[16];
    SetLastError(0);
    CHECK(GetExpandedNameW((LPWSTR)L"", wbuf) == 0 && GetLastError() == ERROR_INVALID_DATA,
          "GetExpandedNameW(empty) gle=%lu", (unsigned long)GetLastError());
}

static void test_snmpapi(void)
{
    typedef DWORD (WINAPI *uptime_t)(void);
    typedef struct { UINT idLength; UINT *ids; } OID_;
    typedef INT (WINAPI *oidcpy_t)(OID_ *, const OID_ *);
    typedef INT (WINAPI *oidapp_t)(OID_ *, const OID_ *);
    uptime_t pUptime = (uptime_t)gpa("snmpapi.dll", "SnmpSvcGetUptime");
    oidcpy_t pCpy = (oidcpy_t)gpa("snmpapi.dll", "SnmpUtilOidCpy");
    oidapp_t pApp = (oidapp_t)gpa("snmpapi.dll", "SnmpUtilOidAppend");
    CHECK(pUptime && pCpy && pApp, "snmpapi exports");
    if (!pUptime || !pCpy || !pApp) return;

    CHECK(pUptime() > 0, "SnmpSvcGetUptime non-zero before InitUptime");

    OID_ dst = { 0, NULL };
    OID_ src_null_ids = { 3, NULL };
    SetLastError(0x4242);
    CHECK(pCpy(&dst, &src_null_ids) == 1 && dst.idLength == 0 && dst.ids == NULL && GetLastError() == 0x4242,
          "SnmpUtilOidCpy(ids=NULL) returns 1 and preserves GLE");
    CHECK(pApp((OID_ *)(uintptr_t)0xfff4, &src_null_ids) == 1 && GetLastError() == 0x4242,
          "SnmpUtilOidAppend(ids=NULL) returns 1 without faulting on dst");
}

static void test_version(void)
{
    /* GetFileVersionInfoW: small buffer -> ERROR_INSUFFICIENT_BUFFER before touching path */
    BYTE small_buf[16];
    SetLastError(0);
    CHECK(!GetFileVersionInfoW((LPCWSTR)(uintptr_t)0x1000, 0, sizeof(small_buf), small_buf) &&
          GetLastError() == ERROR_INSUFFICIENT_BUFFER,
          "GetFileVersionInfoW(unmapped, small) gle=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(!GetFileVersionInfoW(NULL, 0, 0, NULL) && GetLastError() == ERROR_INSUFFICIENT_BUFFER,
          "GetFileVersionInfoW(NULL, 0) gle=%lu", (unsigned long)GetLastError());

    /* VerLanguageNameW large cchLang on real buffer succeeds */
    WCHAR lang[64];
    DWORD n = VerLanguageNameW(0x0000, lang, 0x7f55aa55u);
    CHECK(n == 16 && wcscmp(lang, L"Language Neutral") == 0, "VerLanguageNameW(large cch) n=%lu", (unsigned long)n);

    /* VerLanguageNameA tiny_buf preserves GLE (Win11 10.0.26100) */
    char alang[4];
    SetLastError(0x99);
    CHECK(VerLanguageNameA(0x0409, alang, 1) == 0 && GetLastError() == 0x99,
          "VerLanguageNameA(cch=1) gle=%lu", (unsigned long)GetLastError());

    /* VerFindFileW sets ERROR_PATH_NOT_FOUND when missing and returns VFF_BUFFTOOSMALL alone */
    WCHAR cur[2], dst[2];
    UINT cl = 1, dl = 1;
    SetLastError(0);
    DWORD vr = VerFindFileW(0, L"nonexistent_w874.dll", L"C:\\windows", L"C:\\app_w874", cur, &cl, dst, &dl);
    CHECK(vr == 4 && GetLastError() == ERROR_PATH_NOT_FOUND, "VerFindFileW vr=%#lx gle=%lu", (unsigned long)vr, (unsigned long)GetLastError());

    /* VerInstallFileW clears GLE on VIF_CANNOTREADSRC */
    WCHAR tmp[16];
    UINT tl = 16;
    SetLastError(0x77);
    DWORD ir = VerInstallFileW(0, L"no_such_w874.dll", L"out.dll", L"C:\\no_dir", L"C:\\no_dir", NULL, tmp, &tl);
    CHECK(ir == 0x00010000u && GetLastError() == 0, "VerInstallFileW ir=%#lx gle=%lu", (unsigned long)ir, (unsigned long)GetLastError());
}

static void test_mspatcha(void)
{
    typedef BOOL (WINAPI *applya_t)(const char *, const char *, const char *, ULONG);
    typedef BOOL (WINAPI *sigbuf_t)(BYTE *, ULONG, ULONG, void *, ULONG, void *, ULONG, void *, ULONG, char *);
    typedef BOOL (WINAPI *applybuf_t)(BYTE *, ULONG, BYTE *, ULONG, BYTE **, ULONG, ULONG *, FILETIME *, ULONG, void *, void *);
    typedef INT  (WINAPI *norm_t)(void *, ULONG, ULONG, void *, ULONG, ULONG, ULONG, void *, ULONG, void *);
    applya_t pApplyA = (applya_t)gpa("mspatcha.dll", "ApplyPatchToFileA");
    sigbuf_t pSigBuf = (sigbuf_t)gpa("mspatcha.dll", "GetFilePatchSignatureByBuffer");
    applybuf_t pApplyBuf = (applybuf_t)gpa("mspatcha.dll", "ApplyPatchToFileByBuffers");
    norm_t pNorm = (norm_t)gpa("mspatcha.dll", "NormalizeFileForPatchSignature");
    CHECK(pApplyA && pSigBuf && pApplyBuf && pNorm, "mspatcha exports");
    if (!pApplyA || !pSigBuf || !pApplyBuf || !pNorm) return;

    SetLastError(0);
    CHECK(!pApplyA(NULL, NULL, NULL, 0) && GetLastError() == ERROR_PATH_NOT_FOUND,
          "ApplyPatchToFileA(NULL) gle=%lu", (unsigned long)GetLastError());

    SetLastError(0);
    CHECK(!pApplyBuf(NULL, 0, NULL, 0, NULL, 0, NULL, NULL, 0, NULL, NULL) && GetLastError() == ERROR_INVALID_PARAMETER,
          "ApplyPatchToFileByBuffers(zero_all) gle=%lu", (unsigned long)GetLastError());

    SetLastError(0);
    CHECK(!pSigBuf(NULL, 0, 0, NULL, 0, NULL, 0, NULL, 0, NULL) && GetLastError() == ERROR_INSUFFICIENT_BUFFER,
          "GetFilePatchSignatureByBuffer(zero_all) gle=%lu", (unsigned long)GetLastError());

    SetLastError(0);
    CHECK(!pSigBuf((BYTE *)(uintptr_t)0x1000, 16, 0, NULL, 0, NULL, 0, NULL, 64, (char *)(uintptr_t)0x1000) &&
          GetLastError() == 0xC0000005u,
          "GetFilePatchSignatureByBuffer(unmapped) gle=%#lx", (unsigned long)GetLastError());

    SetLastError(0x5555);
    CHECK(pNorm(NULL, 0, 0, NULL, 0, 0, 0, NULL, 0, NULL) == 1 && GetLastError() == 0x5555,
          "NormalizeFileForPatchSignature(empty) == 1, preserves GLE");

    BYTE b[16] = "AAAABBBBCCCCDDDD";
    struct { ULONG off, len; } ig = { 4, 4 };
    CHECK(pNorm(b, 16, 0, NULL, 0, 0, 1, &ig, 0, NULL) == 2 && b[4] == 0,
          "NormalizeFileForPatchSignature(modifies) == 2");
    CHECK(pNorm(b, 16, 0, NULL, 0, 0, 1, &ig, 0, NULL) == 1,
          "NormalizeFileForPatchSignature(idempotent) == 1");
}

static void test_bcrypt(void)
{
    ULONG res = 0;
    CHECK(BCryptEncrypt(NULL, NULL, 0, NULL, NULL, 0, NULL, 0, NULL, 0) == (NTSTATUS)0xC000000Du, "BCryptEncrypt zero_all");
    CHECK(BCryptDecrypt(NULL, NULL, 0, NULL, NULL, 0, NULL, 0, NULL, 0) == (NTSTATUS)0xC000000Du, "BCryptDecrypt zero_all");
    CHECK(BCryptGetProperty(NULL, NULL, NULL, 0, NULL, 0) == (NTSTATUS)0xC000000Du, "BCryptGetProperty zero_all");
    CHECK(BCryptGetProperty((BCRYPT_HANDLE)(uintptr_t)0xfff4, L"ObjectLength", NULL, 0, &res, 1) == (NTSTATUS)0xC000000Du,
          "BCryptGetProperty bad flags");
    CHECK(BCryptSetProperty(NULL, NULL, NULL, 0, 0) == (NTSTATUS)0xC000000Du, "BCryptSetProperty zero_all");
    CHECK(BCryptDeriveKeyPBKDF2(NULL, NULL, 0, NULL, 0, 0, NULL, 0, 0) == (NTSTATUS)0xC000000Du, "PBKDF2 zero_all");
    CHECK(BCryptDeriveKeyCapi(NULL, NULL, NULL, 0, 0) == (NTSTATUS)0xC000000Du, "DeriveKeyCapi zero_all");
    CHECK(BCryptGenRandom((BCRYPT_ALG_HANDLE)(uintptr_t)0xfff4, (PUCHAR)&res, 4, BCRYPT_USE_SYSTEM_PREFERRED_RNG) == (NTSTATUS)0xC000000Du,
          "BCryptGenRandom sys_pref + non-null alg");

    ULONG cnt = 0;
    BCRYPT_ALGORITHM_IDENTIFIER *algs = NULL;
    CHECK(BCryptEnumAlgorithms(BCRYPT_CIPHER_OPERATION, &cnt, &algs, 1) == (NTSTATUS)0xC000000Du, "BCryptEnumAlgorithms bad flags");
    CHECK(BCryptEnumAlgorithms(BCRYPT_CIPHER_OPERATION, (ULONG *)(uintptr_t)0x1000, (BCRYPT_ALGORITHM_IDENTIFIER **)(uintptr_t)0x1000, 0) == (NTSTATUS)0xC000000Du,
          "BCryptEnumAlgorithms unmapped safe");
}

static void test_mf(void)
{
    typedef HRESULT (WINAPI *sink_av_t)(void *, void *, void *, void **);
    typedef HRESULT (WINAPI *clock_t)(void **);
    typedef HRESULT (WINAPI *seq_t)(void *, void **);
    typedef HRESULT (WINAPI *node_t)(DWORD, void **);
    typedef HRESULT (WINAPI *mimes_t)(void *);
    typedef HRESULT (WINAPI *trans_t)(const GUID *, DWORD, void *, void **);
    sink_av_t pMpeg4 = (sink_av_t)gpa("mf.dll", "MFCreateMPEG4MediaSink");
    clock_t pClk = (clock_t)gpa("mf.dll", "MFCreatePresentationClock");
    seq_t pSeq = (seq_t)gpa("mf.dll", "MFCreateSequencerSource");
    node_t pNode = (node_t)gpa("mf.dll", "MFCreateTopologyNode");
    mimes_t pMimes = (mimes_t)gpa("mf.dll", "MFGetSupportedMimeTypes");
    trans_t pTrans = (trans_t)gpa("mf.dll", "MFTranscodeGetAudioOutputAvailableTypes");
    CHECK(pMpeg4 && pClk && pSeq && pNode && pMimes && pTrans, "mf exports");
    if (!pMpeg4 || !pClk || !pSeq || !pNode || !pMimes || !pTrans) return;

    /* Before COM / MFStartup */
    CHECK(pMpeg4((void *)(uintptr_t)0x1000, NULL, NULL, (void **)(uintptr_t)0x1000) == (HRESULT)0x800401F0u,
          "MFCreateMPEG4MediaSink before COM/MF -> CO_E_NOTINITIALIZED");
    CHECK(pClk((void **)(uintptr_t)0x1000) == (HRESULT)0xC00D3E85u,
          "MFCreatePresentationClock before MFStartup -> MF_E_SHUTDOWN");
    CHECK(pSeq(NULL, NULL) == E_POINTER, "MFCreateSequencerSource(NULL) -> E_POINTER");
    CHECK(pSeq(NULL, (void **)(uintptr_t)0x1000) == (HRESULT)0xC00D3E85u,
          "MFCreateSequencerSource before MFStartup -> MF_E_SHUTDOWN");
    CHECK(pNode(999, (void **)(uintptr_t)0x1000) == E_INVALIDARG,
          "MFCreateTopologyNode invalid type before deref");

    BYTE pv[24] = { 3, 0 }; /* vt = VT_I4 != VT_EMPTY */
    CHECK(pMimes(pv) == (HRESULT)0xC00D36EAu, "MFGetSupportedMimeTypes non-empty PV -> MF_E_PROPERTY_NOT_EMPTY");

    GUID dummy = { 1, 2, 3, { 4 } };
    void *col = NULL;
    CHECK(pTrans(&dummy, 0x7f55aa55u, NULL, &col) == (HRESULT)0x800703ECu, "MFTranscode bad flags");
    CHECK(pTrans(&dummy, 1, NULL, &col) == (HRESULT)0xC00D5212u, "MFTranscode unknown codec -> MF_E_TOPO_CODEC_NOT_FOUND");
}

static void test_winsock_before_startup(void)
{
    /* Must run BEFORE WSAStartup */
    CHECK(WSALookupServiceEnd((HANDLE)(uintptr_t)0x1234) == SOCKET_ERROR && WSAGetLastError() == WSANOTINITIALISED,
          "WSALookupServiceEnd uninit=%d", WSAGetLastError());
    DWORD len = 0;
    CHECK(WSAGetServiceClassNameByClassIdW((LPGUID)(uintptr_t)0x1000, NULL, (LPDWORD)(uintptr_t)0x1000) == SOCKET_ERROR &&
          WSAGetLastError() == WSANOTINITIALISED,
          "WSAGetServiceClassNameByClassIdW uninit safe=%d", WSAGetLastError());
    CHECK(WSAGetServiceClassInfoW((LPGUID)(uintptr_t)0x1000, (LPGUID)(uintptr_t)0x1000, &len, NULL) == SOCKET_ERROR &&
          WSAGetLastError() == WSAEINVAL,   /* the NULL buffer first (Win11 26100, wave_874:230) */
          "WSAGetServiceClassInfoW uninit safe=%d", WSAGetLastError());
    CHECK(WSAGetServiceClassInfoW(NULL, NULL, NULL, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAEINVAL,
          "WSAGetServiceClassInfoW zero_all=%d", WSAGetLastError());
    CHECK(WSAEnumProtocolsA(NULL, NULL, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT,
          "WSAEnumProtocolsA(NULL len)=%d", WSAGetLastError());

    typedef int (WINAPI *wsc_enum_t)(int *, void *, DWORD *, int *);
    wsc_enum_t pWscEnum = (wsc_enum_t)gpa("ws2_32.dll", "WSCEnumProtocols");
    CHECK(pWscEnum != NULL, "WSCEnumProtocols export");
    if (pWscEnum) {
        SetLastError(0x77);
        CHECK(pWscEnum(NULL, NULL, (DWORD *)(uintptr_t)0x1000, (int *)(uintptr_t)0x1000) == SOCKET_ERROR &&
              GetLastError() == 0,
              "WSCEnumProtocols unmapped safe + GLE=0");
    }

    /* wsock32: GetAddressByNameA/GetServiceA with non-NULL async -> ERROR_NOT_SUPPORTED (50) */
    typedef int (WINAPI *gabn_t)(DWORD, GUID *, char *, int *, DWORD, void *, void *, DWORD *, char *, DWORD *);
    typedef int (WINAPI *gtbn_t)(const char *, GUID *);
    typedef int (WINAPI *ep_t)(int *, void *, DWORD *);
    gabn_t pGabn = (gabn_t)gpa("wsock32.dll", "GetAddressByNameA");
    gtbn_t pGtbn = (gtbn_t)gpa("wsock32.dll", "GetTypeByNameA");
    ep_t pEp = (ep_t)gpa("wsock32.dll", "EnumProtocolsA");
    CHECK(pGabn && pGtbn && pEp, "wsock32 exports");
    if (pGabn && pGtbn && pEp) {
        int dummy_async = 1;
        CHECK(pGabn(0, NULL, NULL, NULL, 0, &dummy_async, NULL, NULL, NULL, NULL) == SOCKET_ERROR &&
              GetLastError() == ERROR_NOT_SUPPORTED,
              "GetAddressByNameA(async!=NULL) gle=%lu", (unsigned long)GetLastError());
        GUID g;
        CHECK(pGtbn("", &g) == SOCKET_ERROR && GetLastError() == ERROR_SERVICE_DOES_NOT_EXIST,
              "GetTypeByNameA(empty) gle=%lu", (unsigned long)GetLastError());
        int bad_proto[2] = { 0x7f55aa55, 0 };
        BYTE tiny[4];
        DWORD tlen = 1;
        CHECK(pEp(bad_proto, tiny, &tlen) == SOCKET_ERROR && GetLastError() == ERROR_INSUFFICIENT_BUFFER,
              "EnumProtocolsA(tiny) gle=%lu", (unsigned long)GetLastError());
    }
}

static void test_combase(void)
{
    typedef ULONG (WINAPI *usz_t)(ULONG *, ULONG, void *);
    typedef unsigned char *(WINAPI *uma_t)(ULONG *, unsigned char *, void *);
    typedef void (WINAPI *ufr_t)(ULONG *, void *);
    typedef HRESULT (WINAPI *irot_enum_t)(void **);
    typedef HRESULT (WINAPI *trim_t)(void *, void *, void **);
    typedef HRESULT (WINAPI *mkref_t)(const WCHAR *, UINT32, void *, void **);
    typedef HRESULT (WINAPI *delhs_t)(void *);
    typedef const WCHAR *(WINAPI *rawbuf_t)(void *, UINT32 *);
    typedef HRESULT (WINAPI *dgaf_t)(void *, void **);
    usz_t pHwSz = (usz_t)gpa("combase.dll", "HWND_UserSize");
    uma_t pHwMa = (uma_t)gpa("combase.dll", "HWND_UserMarshal");
    ufr_t pHwFr = (ufr_t)gpa("combase.dll", "HWND_UserFree");
    usz_t pHsSz = (usz_t)gpa("combase.dll", "HSTRING_UserSize");
    uma_t pHsMa = (uma_t)gpa("combase.dll", "HSTRING_UserMarshal");
    irot_enum_t pIrotEnum = (irot_enum_t)gpa("combase.dll", "InternalIrotEnumRunning");
    trim_t pTrimS = (trim_t)gpa("combase.dll", "WindowsTrimStringStart");
    trim_t pTrimE = (trim_t)gpa("combase.dll", "WindowsTrimStringEnd");
    mkref_t pMkRef = (mkref_t)gpa("combase.dll", "WindowsCreateStringReference");
    delhs_t pDelHs = (delhs_t)gpa("combase.dll", "WindowsDeleteString");
    rawbuf_t pRawBuf = (rawbuf_t)gpa("combase.dll", "WindowsGetStringRawBuffer");
    dgaf_t pDgaf = (dgaf_t)gpa("combase.dll", "DllGetActivationFactory");
    CHECK(pHwSz && pHwMa && pHwFr && pHsSz && pHsMa && pIrotEnum && pTrimS && pTrimE && pMkRef && pDelHs && pRawBuf && pDgaf, "combase exports");
    if (!pHwSz || !pHwMa || !pHwFr || !pHsSz || !pHsMa || !pIrotEnum || !pTrimS || !pTrimE || !pMkRef || !pDelHs || !pRawBuf || !pDgaf) return;

    CHECK(pHwSz(NULL, 0, NULL) == 0, "HWND_UserSize(zero_all) == 0");
    CHECK(pHwMa(NULL, NULL, NULL) == NULL, "HWND_UserMarshal(zero_all) == NULL");
    pHwFr((ULONG *)(uintptr_t)0x1000, (void *)(uintptr_t)0x1000);
    CHECK(pHsSz(NULL, 0, NULL) == 0, "HSTRING_UserSize(zero_all) == 0");
    CHECK(pHsMa(NULL, NULL, NULL) == NULL, "HSTRING_UserMarshal(zero_all) == NULL");
    CHECK(pIrotEnum((void **)(uintptr_t)0x1000) == E_NOTIMPL, "InternalIrotEnumRunning before CoInit -> E_NOTIMPL");
    void *out = NULL;
    CHECK(pTrimS((void *)(uintptr_t)0xfff4, (void *)(uintptr_t)0xfff4, &out) == E_INVALIDARG,
          "WindowsTrimStringStart(bad_handle) -> E_INVALIDARG");

    /* Page-boundary fast-pass HSTRING_HEADER (24B on x64, 20B on x86) must not overread into guard page */
    BYTE *pages = (BYTE *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(pages != NULL, "VirtualAlloc for HSTRING_HEADER boundary");
    if (pages) {
        DWORD old_prot = 0;
        CHECK(VirtualProtect(pages + 4096, 4096, PAGE_NOACCESS, &old_prot), "VirtualProtect guard page");
        const size_t hdr_sz = sizeof(void *) == 8 ? 24 : 20;
        void *hdr1 = pages + 4096 - hdr_sz;
        void *hdr2 = pages + 4096 - 2 * hdr_sz;
        void *hs_src = NULL, *hs_trim = NULL, *hs_out = NULL;
        CHECK(pMkRef(L"  abc  ", 7, hdr1, &hs_src) == S_OK && hs_src == hdr1, "WindowsCreateStringReference src");
        CHECK(pMkRef(L" ", 1, hdr2, &hs_trim) == S_OK && hs_trim == hdr2, "WindowsCreateStringReference trim");
        CHECK(pTrimS(hs_src, hs_trim, &hs_out) == S_OK && hs_out != NULL, "WindowsTrimStringStart fast-pass boundary");
        if (hs_out) {
            UINT32 len = 0;
            const WCHAR *raw = pRawBuf(hs_out, &len);
            CHECK(len == 5 && wcscmp(raw, L"abc  ") == 0, "WindowsTrimStringStart content");
            pDelHs(hs_out);
            hs_out = NULL;
        }
        CHECK(pTrimE(hs_src, hs_trim, &hs_out) == S_OK && hs_out != NULL, "WindowsTrimStringEnd fast-pass boundary");
        if (hs_out) {
            UINT32 len = 0;
            const WCHAR *raw = pRawBuf(hs_out, &len);
            CHECK(len == 5 && wcscmp(raw, L"  abc") == 0, "WindowsTrimStringEnd content");
            pDelHs(hs_out);
            hs_out = NULL;
        }
        void *fac = NULL;
        HRESULT dhr = pDgaf(hs_src, &fac);
        CHECK(dhr != E_INVALIDARG && fac == NULL, "DllGetActivationFactory fast-pass boundary hr=0x%lx", (unsigned long)dhr);
        VirtualFree(pages, 0, MEM_RELEASE);
    }
}

static void test_gdiplus(void)
{
    typedef void *(WINAPI *alloc_t)(SIZE_T);
    typedef int (WINAPI *get_mode_t)(void *, INT *);
    typedef int (WINAPI *draw_poly_t)(void *, void *, void *, INT);
    typedef int (WINAPI *clone_rgn_t)(void *, void **);
    typedef int (WINAPI *del_pfc_t)(void **);
    typedef int (WINAPI *stream_file_t)(const WCHAR *, UINT, void **);
    typedef int (WINAPI *gen_fam_t)(void **);
    typedef int (WINAPI *mul_xf_t)(void *, void *, INT);
    typedef int (WINAPI *rec_mf_i_t)(HDC, INT, const void *, INT, const WCHAR *, void **);
    typedef int (WINAPI *rec_mff_i_t)(const WCHAR *, HDC, INT, const void *, INT, const WCHAR *, void **);
    typedef int (WINAPI *rec_mfs_i_t)(void *, HDC, INT, const void *, INT, const WCHAR *, void **);
    alloc_t pAlloc = (alloc_t)gpa("gdiplus.dll", "GdipAlloc");
    get_mode_t pGetMode = (get_mode_t)gpa("gdiplus.dll", "GdipGetSmoothingMode");
    draw_poly_t pDrawPolyI = (draw_poly_t)gpa("gdiplus.dll", "GdipDrawPolygonI");
    clone_rgn_t pCloneRgn = (clone_rgn_t)gpa("gdiplus.dll", "GdipCloneRegion");
    del_pfc_t pDelPfc = (del_pfc_t)gpa("gdiplus.dll", "GdipDeletePrivateFontCollection");
    stream_file_t pStrmFile = (stream_file_t)gpa("gdiplus.dll", "GdipCreateStreamOnFile");
    gen_fam_t pGenFam = (gen_fam_t)gpa("gdiplus.dll", "GdipGetGenericFontFamilySansSerif");
    mul_xf_t pMulWorld = (mul_xf_t)gpa("gdiplus.dll", "GdipMultiplyWorldTransform");
    rec_mf_i_t pRecMfI = (rec_mf_i_t)gpa("gdiplus.dll", "GdipRecordMetafileI");
    rec_mff_i_t pRecMffI = (rec_mff_i_t)gpa("gdiplus.dll", "GdipRecordMetafileFileNameI");
    rec_mfs_i_t pRecMfsI = (rec_mfs_i_t)gpa("gdiplus.dll", "GdipRecordMetafileStreamI");
    CHECK(pAlloc && pGetMode && pDrawPolyI && pCloneRgn && pDelPfc && pStrmFile && pGenFam && pMulWorld &&
          pRecMfI && pRecMffI && pRecMfsI, "gdiplus exports");
    if (!pAlloc || !pGetMode || !pDrawPolyI || !pCloneRgn || !pDelPfc || !pStrmFile || !pGenFam || !pMulWorld ||
        !pRecMfI || !pRecMffI || !pRecMfsI) return;

    /* Before GdiplusStartup */
    CHECK(pAlloc(16) == NULL, "GdipAlloc before GdiplusStartup -> NULL");
    CHECK(pCloneRgn(NULL, NULL) == 18 /* GdiplusNotInitialized */, "GdipCloneRegion before startup");
    CHECK(pDelPfc((void **)(uintptr_t)0x1000) == 18 /* GdiplusNotInitialized */, "GdipDeletePrivateFontCollection safe");
    CHECK(pStrmFile(NULL, 0, NULL) == 6 /* NotImplemented */, "GdipCreateStreamOnFile -> NotImplemented");
    CHECK(pGenFam(NULL) == 2 /* InvalidParameter */, "GdipGetGenericFontFamilySansSerif(NULL) -> InvalidParameter");
    CHECK(pMulWorld(NULL, NULL, 0) == 0 /* Ok */, "GdipMultiplyWorldTransform(zero_all) -> Ok");
    void *mf_out = (void *)(uintptr_t)0xdeadbeef;
    INT rect_i[4] = { 0, 0, 10, 10 };
    CHECK(pRecMfI((HDC)(uintptr_t)1, 3, rect_i, 2, NULL, (void **)(uintptr_t)0x1000) == 2 /* InvalidParameter */,
          "GdipRecordMetafileI(bad out) -> InvalidParameter");
    CHECK(pRecMfI((HDC)(uintptr_t)1, 3, rect_i, 2, NULL, &mf_out) == 18 /* GdiplusNotInitialized */,
          "GdipRecordMetafileI before startup -> GdiplusNotInitialized");
    CHECK(pRecMffI(L"C:\\tmp.emf", (HDC)(uintptr_t)1, 3, rect_i, 2, NULL, &mf_out) == 18 /* GdiplusNotInitialized */,
          "GdipRecordMetafileFileNameI before startup -> GdiplusNotInitialized");
    CHECK(pRecMfsI((void *)(uintptr_t)1, (HDC)(uintptr_t)1, 3, rect_i, 2, NULL, &mf_out) == 18 /* GdiplusNotInitialized */,
          "GdipRecordMetafileStreamI before startup -> GdiplusNotInitialized");

    /* Bogus non-NULL GpGraphics* rejected by GP_LOCK, huge count -> OutOfMemory without hang */
    BYTE bogus[64] = { 3, 0, 0, 0 };
    INT mode = -1;
    CHECK(pGetMode(bogus, &mode) == 2 /* InvalidParameter */, "GdipGetSmoothingMode(bogus) -> InvalidParameter");
    CHECK(pDrawPolyI(bogus, bogus, bogus, 0x7f55aa55) == 3 /* OutOfMemory */,
          "GdipDrawPolygonI(huge count) -> OutOfMemory fast");
}

int main(void)
{
    test_winsock_before_startup();
    test_lz32();
    test_snmpapi();
    test_version();
    test_mspatcha();
    test_bcrypt();
    test_mf();
    test_combase();
    test_gdiplus();
    if (g_fails) {
        fprintf(stderr, "WAVE_874 FAILED (%d)\n", g_fails);
        return 1;
    }
    printf("WAVE_874 OK\n");
    return 0;
}
