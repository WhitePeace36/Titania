/*
 * wave_1315_track4_pass2_audit: Dual-arch regression test for Wave 1315 Track 4 Pass-2 audit fixes:
 *   - P2-L1/S8/S9: MSI set_state() unlocked costing() + MsiEnumPatchesW/A NULL transforms & len probe
 *   - P2-L2/U1:    DirectShow FilterGraph unlocked AddFilter/RemoveFilter/Seeking + E_PROP_ID_UNSUPPORTED (0x80070490)
 *   - P2-L3/L6/L7: MF Session actor/unlocked commands & Shutdown, NamedPropertyStore re-entrant AddRef, SinkActivate
 *   - P2-S1:       MXWriterObj::read_bstr_ptr forged BSTR length bound + probe
 *   - P2-S3/P6:    shlwapi FDSA_* pointer probing + overflow guard, WINAPI Str/Path hot helpers
 *   - P2-S5:       oleaut32 SafeArray* non-clamped probing + host-stack SafeArrayCreateVector parity
 *   - P2-P3/P7:    ddraw WINAPI AddRef/Release + marshal O(1) cookie_idx + swap-and-pop churn
 */
#define COBJMACROS
#include <windows.h>
#include <ole2.h>
#include <oleauto.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

/* ================================================================ 1. oleaut32 SafeArray* probes (P2-S5) */

static void test_oleaut32_safearray_probes(void)
{
    SAFEARRAY *sa_bad = SafeArrayCreate(VT_I4, 1, (SAFEARRAYBOUND *)(uintptr_t)0x1);
    CHECK(sa_bad == NULL, "SafeArrayCreate(bad bounds) -> %p", (void *)sa_bad);

    SAFEARRAYBOUND b1 = { 4, 0 };
    sa_bad = SafeArrayCreateEx(VT_UNKNOWN, 1, &b1, (void *)(uintptr_t)0x1);
    CHECK(sa_bad == NULL, "SafeArrayCreateEx(VT_UNKNOWN, bad extra) -> %p", (void *)sa_bad);

    HRESULT hr = SafeArrayAllocDescriptor(1, (SAFEARRAY **)(uintptr_t)0x1);
    CHECK(hr == E_INVALIDARG, "SafeArrayAllocDescriptor(bad out) -> 0x%08lx", (unsigned long)hr);

    hr = SafeArrayAllocDescriptorEx(VT_I4, 1, (SAFEARRAY **)(uintptr_t)0x1);
    CHECK(hr == E_POINTER, "SafeArrayAllocDescriptorEx(bad out) -> 0x%08lx", (unsigned long)hr);

    CHECK(SafeArrayGetDim((SAFEARRAY *)(uintptr_t)0x1) == 0, "SafeArrayGetDim(bad psa)");
    CHECK(SafeArrayGetElemsize((SAFEARRAY *)(uintptr_t)0x1) == 0, "SafeArrayGetElemsize(bad psa)");

    LONG ub = 0, lb = 0;
    hr = SafeArrayGetUBound((SAFEARRAY *)(uintptr_t)0x1, 1, &ub);
    CHECK(hr == E_INVALIDARG, "SafeArrayGetUBound(bad psa) -> 0x%08lx", (unsigned long)hr);

    hr = SafeArrayLock((SAFEARRAY *)(uintptr_t)0x1);
    CHECK(hr == E_INVALIDARG, "SafeArrayLock(bad psa) -> 0x%08lx", (unsigned long)hr);

    hr = SafeArrayDestroy((SAFEARRAY *)(uintptr_t)0x1);
    CHECK(hr == E_INVALIDARG, "SafeArrayDestroy(bad psa) -> 0x%08lx", (unsigned long)hr);

    /* Valid SafeArrayCreateVector exercises internal host-stack SAFEARRAYBOUND on i386 too */
    SAFEARRAY *sa = SafeArrayCreateVector(VT_I4, 0, 4);
    CHECK(sa != NULL, "SafeArrayCreateVector(VT_I4, 0, 4)");
    if (!sa) return;

    CHECK(SafeArrayGetDim(sa) == 1, "GetDim == 1");
    CHECK(SafeArrayGetElemsize(sa) == 4, "GetElemsize == 4");
    CHECK(SafeArrayGetLBound(sa, 1, &lb) == S_OK && lb == 0, "GetLBound");
    CHECK(SafeArrayGetUBound(sa, 1, &ub) == S_OK && ub == 3, "GetUBound");
    CHECK(SafeArrayGetLBound(sa, 1, (LONG *)(uintptr_t)0x1) == E_INVALIDARG, "GetLBound(bad out)");
    CHECK(SafeArrayGetVartype(sa, (VARTYPE *)(uintptr_t)0x1) == E_INVALIDARG, "GetVartype(bad out)");

    LONG idx0 = 0;
    LONG val = 0x12345678, got = 0;
    void *elem = NULL;
    CHECK(SafeArrayPtrOfIndex(sa, (LONG *)(uintptr_t)0x1, &elem) == E_INVALIDARG, "PtrOfIndex(bad idx)");
    CHECK(SafeArrayPtrOfIndex(sa, &idx0, (void **)(uintptr_t)0x1) == E_INVALIDARG, "PtrOfIndex(bad out)");
    CHECK(SafeArrayPutElement(sa, (LONG *)(uintptr_t)0x1, &val) == E_INVALIDARG, "PutElement(bad idx)");
    CHECK(SafeArrayPutElement(sa, &idx0, (void *)(uintptr_t)0x1) == E_INVALIDARG, "PutElement(bad val)");
    CHECK(SafeArrayGetElement(sa, &idx0, (void *)(uintptr_t)0x1) == E_INVALIDARG, "GetElement(bad out)");

    CHECK(SafeArrayPutElement(sa, &idx0, &val) == S_OK, "PutElement valid");
    CHECK(SafeArrayGetElement(sa, &idx0, &got) == S_OK && got == val, "GetElement valid -> 0x%lx", (unsigned long)got);
    CHECK(SafeArrayDestroy(sa) == S_OK, "SafeArrayDestroy valid");
}

/* ================================================================ 2. shlwapi FDSA_* + Str/Path (P2-S3, P2-P6) */

typedef struct {
    DWORD num_items;
    void *mem;
    DWORD blocks_alloced;
    BYTE inc, block_size, flags;
} FDSA_INFO_T;

typedef BOOL  (WINAPI *pFDSA_Initialize)(DWORD, DWORD, FDSA_INFO_T *, void *, DWORD);
typedef BOOL  (WINAPI *pFDSA_Destroy)(FDSA_INFO_T *);
typedef DWORD (WINAPI *pFDSA_InsertItem)(FDSA_INFO_T *, DWORD, const void *);
typedef BOOL  (WINAPI *pFDSA_DeleteItem)(FDSA_INFO_T *, DWORD);
typedef int   (WINAPI *pStrCmpW)(LPCWSTR, LPCWSTR);
typedef LPWSTR (WINAPI *pStrStrIW)(LPCWSTR, LPCWSTR);
typedef LPWSTR (WINAPI *pPathSkipRootW)(LPCWSTR);
typedef BOOL  (WINAPI *pPathRemoveFileSpecW)(LPWSTR);
typedef int   (WINAPI *pPathGetDriveNumberW)(LPCWSTR);
typedef BOOL  (WINAPI *pPathMatchSpecW)(LPCWSTR, LPCWSTR);

static void test_shlwapi_fdsa_and_strpath(void)
{
    HMODULE sh = LoadLibraryA("shlwapi.dll");
    CHECK(sh != NULL, "LoadLibraryA(shlwapi.dll)");
    if (!sh) return;

    pFDSA_Initialize f_init = (pFDSA_Initialize)GetProcAddress(sh, "FDSA_Initialize");
    pFDSA_Destroy    f_dest = (pFDSA_Destroy)GetProcAddress(sh, "FDSA_Destroy");
    pFDSA_InsertItem f_ins  = (pFDSA_InsertItem)GetProcAddress(sh, "FDSA_InsertItem");
    pFDSA_DeleteItem f_del  = (pFDSA_DeleteItem)GetProcAddress(sh, "FDSA_DeleteItem");
    CHECK(f_init && f_dest && f_ins && f_del, "FDSA_* exports resolved");
    if (f_init && f_dest && f_ins && f_del) {
        DWORD dummy = 42;
        CHECK(!f_init(4, 2, (FDSA_INFO_T *)(uintptr_t)0x1, NULL, 0), "FDSA_Initialize(bad info)");
        CHECK(f_dest((FDSA_INFO_T *)(uintptr_t)0x1) == TRUE, "FDSA_Destroy(bad info)");
        CHECK(f_ins((FDSA_INFO_T *)(uintptr_t)0x1, 0, &dummy) == (DWORD)-1, "FDSA_InsertItem(bad info)");
        CHECK(!f_del((FDSA_INFO_T *)(uintptr_t)0x1, 0), "FDSA_DeleteItem(bad info)");

        DWORD init_buf[2] = { 0, 0 };
        FDSA_INFO_T info;
        CHECK(f_init(sizeof(DWORD), 2, &info, init_buf, 2), "FDSA_Initialize valid");
        CHECK(f_ins(&info, 0, (const void *)(uintptr_t)0x1) == (DWORD)-1, "FDSA_InsertItem(bad block)");

        for (DWORD i = 0; i < 5; i++) {
            DWORD v = 100 + i;
            DWORD idx = f_ins(&info, i, &v);
            CHECK(idx == i, "FDSA_InsertItem #%lu -> %lu", (unsigned long)i, (unsigned long)idx);
        }
        CHECK(info.num_items == 5 && (info.flags & 1), "FDSA grew to heap");
        CHECK(f_del(&info, 2) && info.num_items == 4, "FDSA_DeleteItem valid");

        /* Overflow guard: num_items == UINT_MAX must fail cleanly without wrap */
        FDSA_INFO_T ovf = info;
        ovf.num_items = 0xFFFFFFFFu;
        ovf.blocks_alloced = 0xFFFFFFFFu;
        CHECK(f_ins(&ovf, 0, &dummy) == (DWORD)-1, "FDSA_InsertItem(UINT_MAX overflow)");

        /* Corrupt num_items > blocks_alloced with small inc must still grow >= num_items + 1 */
        DWORD small_buf[16];
        for (DWORD i = 0; i < 16; i++) small_buf[i] = i;
        FDSA_INFO_T skew = { 10, small_buf, 2, 1, sizeof(DWORD), 0 };
        CHECK(f_ins(&skew, 10, &dummy) == 10, "FDSA_InsertItem(num_items > blocks_alloced)");
        CHECK(skew.blocks_alloced >= 11 && skew.num_items == 11, "FDSA_InsertItem grew to >= 11");
        f_dest(&skew);
        f_dest(&info);
    }

    pStrCmpW s_cmp = (pStrCmpW)GetProcAddress(sh, "StrCmpW");
    pStrStrIW s_stri = (pStrStrIW)GetProcAddress(sh, "StrStrIW");
    pPathSkipRootW p_skip = (pPathSkipRootW)GetProcAddress(sh, "PathSkipRootW");
    pPathRemoveFileSpecW p_rm = (pPathRemoveFileSpecW)GetProcAddress(sh, "PathRemoveFileSpecW");
    pPathGetDriveNumberW p_drv = (pPathGetDriveNumberW)GetProcAddress(sh, "PathGetDriveNumberW");
    pPathMatchSpecW p_match = (pPathMatchSpecW)GetProcAddress(sh, "PathMatchSpecW");
    CHECK(s_cmp && s_cmp(L"abc", L"abc") == 0 && s_cmp(L"abc", L"abd") < 0, "StrCmpW");
    CHECK(s_stri && s_stri(L"HelloWorld", L"world") != NULL, "StrStrIW");
    CHECK(p_skip && wcscmp(p_skip(L"C:\\dir\\file.txt"), L"dir\\file.txt") == 0, "PathSkipRootW");
    WCHAR pbuf[64] = L"C:\\dir\\file.txt";
    CHECK(p_rm && p_rm(pbuf) && wcscmp(pbuf, L"C:\\dir") == 0, "PathRemoveFileSpecW");
    CHECK(p_drv && p_drv(L"D:\\x") == 3, "PathGetDriveNumberW");
    CHECK(p_match && p_match(L"foo.txt", L"*.TXT") == TRUE, "PathMatchSpecW");
    FreeLibrary(sh);
}

/* ================================================================ 3. MXWriter forged BSTR (P2-S1) */

static const GUID kCLSID_MXXMLWriter60        = { 0x88d96a0f, 0xf192, 0x11d4, { 0xa6,0x5f,0x00,0x40,0x96,0x32,0x51,0xe5 } };
static const GUID kIID_IVBSAXContentHandler   = { 0x2ed7290a, 0x4dd5, 0x4b46, { 0xbb,0x26,0x4e,0x41,0x55,0xe7,0x7f,0xaa } };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetTypeInfoCount)(void *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(void *, UINT, LCID, void **);
    HRESULT (WINAPI *GetIDsOfNames)(void *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(void *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *putref_documentLocator)(void *, void *);
    HRESULT (WINAPI *startDocument)(void *);
    HRESULT (WINAPI *endDocument)(void *);
    HRESULT (WINAPI *startPrefixMapping)(void *, BSTR *, BSTR *);
    HRESULT (WINAPI *endPrefixMapping)(void *, BSTR *, BSTR *);
    HRESULT (WINAPI *startElement)(void *, BSTR *, BSTR *, BSTR *, void *);
    HRESULT (WINAPI *endElement)(void *, BSTR *, BSTR *, BSTR *);
    HRESULT (WINAPI *characters)(void *, BSTR *);
} IVBSAXContentHandlerVtbl_t;

typedef struct { IVBSAXContentHandlerVtbl_t *lpVtbl; } IVBSAXContentHandler_t;

static void test_mxwriter_forged_bstr(void)
{
    IVBSAXContentHandler_t *ch = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_MXXMLWriter60, NULL, CLSCTX_INPROC_SERVER, &kIID_IVBSAXContentHandler, (void **)&ch);
    CHECK(hr == S_OK && ch != NULL, "CoCreateInstance(MXXMLWriter60, IVBSAXContentHandler) -> 0x%08lx", (unsigned long)hr);
    if (!ch) return;

    ch->lpVtbl->startDocument(ch);

    /* Allocate 2 pages, make 2nd PAGE_NOACCESS, place forged BSTR near end of page 1 claiming 0x7FFFFFF0 bytes */
    BYTE *pages = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(pages != NULL, "VirtualAlloc guard test");
    if (pages) {
        DWORD oldp = 0;
        VirtualProtect(pages + 4096, 4096, PAGE_NOACCESS, &oldp);
        DWORD *len_hdr = (DWORD *)(pages + 4096 - 16);
        *len_hdr = 0x7FFFFFF0u;
        WCHAR *raw = (WCHAR *)(len_hdr + 1);
        raw[0] = L'A'; raw[1] = 0;
        BSTR forged = (BSTR)raw;
        BSTR empty = SysAllocString(L"");
        /* startElement always uses use_syslen=true (even on MXXMLWriter60), exercising P2-S1 directly */
        hr = ch->lpVtbl->startElement(ch, &empty, &forged, &forged, NULL);
        CHECK(hr == E_INVALIDARG, "MXWriter::startElement(forged huge BSTR) must fail E_INVALIDARG, got 0x%08lx", (unsigned long)hr);

        /* Also test smaller forged BSTR that crosses into unmapped guard page */
        *len_hdr = 256u; /* 128 WCHARs, only 12 bytes left before guard page */
        hr = ch->lpVtbl->startElement(ch, &empty, &forged, &forged, NULL);
        CHECK(hr == E_INVALIDARG, "MXWriter::startElement(guard-crossing BSTR) must fail E_INVALIDARG, got 0x%08lx", (unsigned long)hr);
        SysFreeString(empty);
        VirtualFree(pages, 0, MEM_RELEASE);
    }

    BSTR good = SysAllocString(L"hello");
    hr = ch->lpVtbl->characters(ch, &good);
    CHECK(hr == S_OK, "MXWriter::characters(valid BSTR) -> 0x%08lx", (unsigned long)hr);
    SysFreeString(good);

    ch->lpVtbl->endDocument(ch);
    ch->lpVtbl->Release(ch);
}

/* ================================================================ 4. MSI set_state & MsiEnumPatches (P2-L1, P2-S8, P2-S9) */

typedef UINT (WINAPI *pMsiEnumPatchesW)(LPCWSTR, DWORD, LPWSTR, LPWSTR, DWORD *);
typedef UINT (WINAPI *pMsiEnumPatchesA)(LPCSTR, DWORD, LPSTR, LPSTR, DWORD *);
typedef UINT (WINAPI *pMsiOpenDatabaseW)(LPCWSTR, LPCWSTR, DWORD *);
typedef UINT (WINAPI *pMsiDatabaseOpenViewW)(DWORD, LPCWSTR, DWORD *);
typedef UINT (WINAPI *pMsiViewExecute)(DWORD, DWORD);
typedef UINT (WINAPI *pMsiDatabaseCommit)(DWORD);
typedef UINT (WINAPI *pMsiCloseHandle)(DWORD);
typedef UINT (WINAPI *pMsiOpenPackageW)(LPCWSTR, DWORD *);
typedef UINT (WINAPI *pMsiDoActionW)(DWORD, LPCWSTR);
typedef UINT (WINAPI *pMsiSetFeatureStateW)(DWORD, LPCWSTR, int);
typedef UINT (WINAPI *pMsiGetPropertyW)(DWORD, LPCWSTR, LPWSTR, DWORD *);

typedef struct {
    pMsiGetPropertyW get_prop;
    DWORD hPkg;
    volatile LONG stop;
} MsiPropReaderCtx;

static DWORD WINAPI msi_prop_reader_thread(void *arg)
{
    MsiPropReaderCtx *ctx = (MsiPropReaderCtx *)arg;
    WCHAR buf[64];
    while (!InterlockedCompareExchange(&ctx->stop, 0, 0)) {
        DWORD sz = 64;
        ctx->get_prop(ctx->hPkg, L"ProductName", buf, &sz);
    }
    return 0;
}

static void msi_exec(pMsiDatabaseOpenViewW open_view, pMsiViewExecute exec, pMsiCloseHandle close_h, DWORD db, LPCWSTR sql)
{
    DWORD v = 0;
    UINT r = open_view(db, sql, &v);
    CHECK(r == 0, "MsiDatabaseOpenViewW(%ls) -> %u", sql, r);
    if (r == 0) {
        r = exec(v, 0);
        CHECK(r == 0, "MsiViewExecute(%ls) -> %u", sql, r);
        close_h(v);
    }
}

static void test_msi_set_state_and_enum_patches(void)
{
    HMODULE msi = LoadLibraryA("msi.dll");
    CHECK(msi != NULL, "LoadLibraryA(msi.dll)");
    if (!msi) return;

    pMsiEnumPatchesW epW = (pMsiEnumPatchesW)GetProcAddress(msi, "MsiEnumPatchesW");
    pMsiEnumPatchesA epA = (pMsiEnumPatchesA)GetProcAddress(msi, "MsiEnumPatchesA");
    CHECK(epW && epA, "MsiEnumPatchesW/A resolved");
    if (epW && epA) {
        WCHAR pw[64] = {0}, tw[64] = {0};
        char pa[64] = {0}, ta[64] = {0};
        DWORD len = 64;
        /* Win11 26100 parity (msi.c:10617): transforms == NULL returns ERROR_INVALID_PARAMETER */
        UINT r = epW(L"{11111111-2222-3333-4444-555555555555}", 0, pw, NULL, &len);
        CHECK(r == ERROR_INVALID_PARAMETER, "MsiEnumPatchesW(NULL transforms) -> %u", r);
        r = epA("{11111111-2222-3333-4444-555555555555}", 0, pa, NULL, &len);
        CHECK(r == ERROR_INVALID_PARAMETER, "MsiEnumPatchesA(NULL transforms) -> %u", r);
        /* bad len pointer with valid transforms must return ERROR_INVALID_PARAMETER cleanly (no fault) */
        r = epW(L"{11111111-2222-3333-4444-555555555555}", 0, pw, tw, (DWORD *)(uintptr_t)0x1);
        CHECK(r == ERROR_INVALID_PARAMETER, "MsiEnumPatchesW(bad len) -> %u", r);
        r = epA("{11111111-2222-3333-4444-555555555555}", 0, pa, ta, (DWORD *)(uintptr_t)0x1);
        CHECK(r == ERROR_INVALID_PARAMETER, "MsiEnumPatchesA(bad len) -> %u", r);
    }

    pMsiOpenDatabaseW open_db = (pMsiOpenDatabaseW)GetProcAddress(msi, "MsiOpenDatabaseW");
    pMsiDatabaseOpenViewW open_view = (pMsiDatabaseOpenViewW)GetProcAddress(msi, "MsiDatabaseOpenViewW");
    pMsiViewExecute exec = (pMsiViewExecute)GetProcAddress(msi, "MsiViewExecute");
    pMsiDatabaseCommit commit = (pMsiDatabaseCommit)GetProcAddress(msi, "MsiDatabaseCommit");
    pMsiCloseHandle close_h = (pMsiCloseHandle)GetProcAddress(msi, "MsiCloseHandle");
    pMsiOpenPackageW open_pkg = (pMsiOpenPackageW)GetProcAddress(msi, "MsiOpenPackageW");
    pMsiDoActionW do_act = (pMsiDoActionW)GetProcAddress(msi, "MsiDoActionW");
    pMsiSetFeatureStateW set_feat = (pMsiSetFeatureStateW)GetProcAddress(msi, "MsiSetFeatureStateW");
    pMsiGetPropertyW get_prop = (pMsiGetPropertyW)GetProcAddress(msi, "MsiGetPropertyW");

    if (open_db && open_view && exec && commit && close_h && open_pkg && do_act && set_feat && get_prop) {
        WCHAR tmpdir[MAX_PATH], dbpath[MAX_PATH];
        GetTempPathW(MAX_PATH, tmpdir);
        wsprintfW(dbpath, L"%sw1315_%lu.msi", tmpdir, (unsigned long)GetCurrentProcessId());
        DeleteFileW(dbpath);

        DWORD hDb = 0;
        UINT r = open_db(dbpath, (LPCWSTR)(uintptr_t)3 /* MSIDBOPEN_CREATE */, &hDb);
        CHECK(r == 0 && hDb != 0, "MsiOpenDatabaseW create -> %u", r);
        if (r == 0 && hDb) {
            msi_exec(open_view, exec, close_h, hDb, L"CREATE TABLE `Property` (`Property` CHAR(72) NOT NULL, `Value` LONGCHAR NOT NULL PRIMARY KEY `Property`)");
            msi_exec(open_view, exec, close_h, hDb, L"CREATE TABLE `Directory` (`Directory` CHAR(72) NOT NULL, `Directory_Parent` CHAR(72), `DefaultDir` CHAR(255) NOT NULL PRIMARY KEY `Directory`)");
            msi_exec(open_view, exec, close_h, hDb, L"CREATE TABLE `Feature` (`Feature` CHAR(38) NOT NULL, `Feature_Parent` CHAR(38), `Title` CHAR(64), `Description` CHAR(255), `Display` SHORT, `Level` SHORT NOT NULL, `Directory_` CHAR(72), `Attributes` SHORT NOT NULL PRIMARY KEY `Feature`)");
            msi_exec(open_view, exec, close_h, hDb, L"CREATE TABLE `Component` (`Component` CHAR(72) NOT NULL, `ComponentId` CHAR(38), `Directory_` CHAR(72) NOT NULL, `Attributes` SHORT NOT NULL, `Condition` CHAR(255), `KeyPath` CHAR(72) PRIMARY KEY `Component`)");
            msi_exec(open_view, exec, close_h, hDb, L"CREATE TABLE `FeatureComponents` (`Feature_` CHAR(38) NOT NULL, `Component_` CHAR(72) NOT NULL PRIMARY KEY `Feature_`, `Component_`)");
            msi_exec(open_view, exec, close_h, hDb, L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductCode', '{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}')");
            msi_exec(open_view, exec, close_h, hDb, L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductName', 'W1315Test')");
            msi_exec(open_view, exec, close_h, hDb, L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductVersion', '1.0.0')");
            msi_exec(open_view, exec, close_h, hDb, L"INSERT INTO `Directory` (`Directory`, `Directory_Parent`, `DefaultDir`) VALUES ('TARGETDIR', '', 'SourceDir')");
            msi_exec(open_view, exec, close_h, hDb, L"INSERT INTO `Feature` (`Feature`, `Feature_Parent`, `Title`, `Description`, `Display`, `Level`, `Directory_`, `Attributes`) VALUES ('F1', '', 'F1', 'F1', 1, 1, 'TARGETDIR', 0)");
            msi_exec(open_view, exec, close_h, hDb, L"INSERT INTO `Component` (`Component`, `ComponentId`, `Directory_`, `Attributes`, `Condition`, `KeyPath`) VALUES ('C1', '{11111111-1111-1111-1111-111111111111}', 'TARGETDIR', 0, 'ProductName', '')");
            msi_exec(open_view, exec, close_h, hDb, L"INSERT INTO `FeatureComponents` (`Feature_`, `Component_`) VALUES ('F1', 'C1')");
            {
                typedef UINT (WINAPI *pGetSiW)(DWORD, LPCWSTR, UINT, DWORD *);
                typedef UINT (WINAPI *pSetSiW)(DWORD, UINT, UINT, int, FILETIME *, LPCWSTR);
                typedef UINT (WINAPI *pPersSi)(DWORD);
                pGetSiW get_si = (pGetSiW)(void *)GetProcAddress(msi, "MsiGetSummaryInformationW");
                pSetSiW set_si = (pSetSiW)(void *)GetProcAddress(msi, "MsiSummaryInfoSetPropertyW");
                pPersSi pers_si = (pPersSi)(void *)GetProcAddress(msi, "MsiSummaryInfoPersist");
                DWORD hSi = 0;
                if (get_si && set_si && pers_si && get_si(hDb, NULL, 4, &hSi) == 0 && hSi) {
                    set_si(hSi, 9, 30, 0, NULL, L"{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEE1315}");
                    set_si(hSi, 14, 3, 200, NULL, NULL);
                    pers_si(hSi);
                    close_h(hSi);
                }
            }
            commit(hDb);
            close_h(hDb);

            DWORD hPkg = 0;
            r = open_pkg(dbpath, &hPkg);
            CHECK(r == 0 && hPkg != 0, "MsiOpenPackageW -> %u", r);
            if (r == 0 && hPkg) {
                CHECK(do_act(hPkg, L"CostInitialize") == 0, "CostInitialize");
                CHECK(do_act(hPkg, L"CostFinalize") == 0, "CostFinalize");

                /* Concurrent MsiSetFeatureStateW (triggers costing() after CostFinalize) + MsiGetPropertyW */
                MsiPropReaderCtx ctx = { get_prop, hPkg, 0 };
                HANDLE th = CreateThread(NULL, 0, msi_prop_reader_thread, &ctx, 0, NULL);
                for (int i = 0; i < 40; i++) {
                    r = set_feat(hPkg, L"F1", (i & 1) ? 3 /* LOCAL */ : 2 /* ABSENT */);
                    CHECK(r == 0, "MsiSetFeatureStateW iter %d -> %u", i, r);
                }
                InterlockedExchange(&ctx.stop, 1);
                if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
                close_h(hPkg);
            }
        }
        DeleteFileW(dbpath);
    }
    FreeLibrary(msi);
}

/* ================================================================ 5. DirectShow E_PROP_ID_UNSUPPORTED + re-entrant FilterGraph (P2-U1, P2-L2) */

static const GUID kCLSID_FilterGraph     = { 0xe436ebb3, 0x524f, 0x11ce, { 0x9f,0x53,0x00,0x20,0xaf,0x0b,0xa7,0x70 } };
static const GUID kIID_IFilterGraph      = { 0x56a8689f, 0x0ad4, 0x11ce, { 0xb0,0x3a,0x00,0x20,0xaf,0x0b,0xa7,0x70 } };
static const GUID kIID_IMediaSeeking     = { 0x36b73880, 0xc2c8, 0x11cf, { 0x8b,0x46,0x00,0x80,0x5f,0x6c,0xef,0x60 } };
static const GUID kIID_IBaseFilter       = { 0x56a86895, 0x0ad4, 0x11ce, { 0xb0,0x3a,0x00,0x20,0xaf,0x0b,0xa7,0x70 } };
static const GUID kIID_IAMFilterMiscFlags = { 0x2dd74950, 0xa890, 0x11d1, { 0xab,0xe8,0x00,0xa0,0xc9,0x05,0xf3,0x75 } };
static const GUID kTIME_FORMAT_MEDIA_TIME = { 0x7b785574, 0x8c82, 0x11cf, { 0xbc,0x0c,0x00,0xaa,0x00,0xac,0x74,0xf6 } };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *AddFilter)(void *, void *, LPCWSTR);
    HRESULT (WINAPI *RemoveFilter)(void *, void *);
    HRESULT (WINAPI *EnumFilters)(void *, void **);
    HRESULT (WINAPI *FindFilterByName)(void *, LPCWSTR, void **);
} IFilterGraphVtbl_t;
typedef struct { IFilterGraphVtbl_t *lpVtbl; } IFilterGraph_t;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetCapabilities)(void *, DWORD *);
    HRESULT (WINAPI *CheckCapabilities)(void *, DWORD *);
    HRESULT (WINAPI *IsFormatSupported)(void *, const GUID *);
    HRESULT (WINAPI *QueryPreferredFormat)(void *, GUID *);
    HRESULT (WINAPI *GetTimeFormat)(void *, GUID *);
    HRESULT (WINAPI *IsUsingTimeFormat)(void *, const GUID *);
    HRESULT (WINAPI *SetTimeFormat)(void *, const GUID *);
    HRESULT (WINAPI *GetDuration)(void *, LONGLONG *);
    HRESULT (WINAPI *GetStopPosition)(void *, LONGLONG *);
    HRESULT (WINAPI *GetCurrentPosition)(void *, LONGLONG *);
    HRESULT (WINAPI *ConvertTimeFormat)(void *, LONGLONG *, const GUID *, LONGLONG, const GUID *);
    HRESULT (WINAPI *SetPositions)(void *, LONGLONG *, DWORD, LONGLONG *, DWORD);
    HRESULT (WINAPI *GetPositions)(void *, LONGLONG *, LONGLONG *);
    HRESULT (WINAPI *GetAvailable)(void *, LONGLONG *, LONGLONG *);
    HRESULT (WINAPI *SetRate)(void *, double);
    HRESULT (WINAPI *GetRate)(void *, double *);
} IMediaSeekingVtbl_t;
typedef struct { IMediaSeekingVtbl_t *lpVtbl; } IMediaSeeking_t;

typedef struct {
    void *lpVtbl;
    void *seek_vtbl;
    void *misc_vtbl;
    LONG refs;
    IFilterGraph_t *graph;
    IMediaSeeking_t *graph_seek;
    int reentered_join;
    int reentered_seek;
} ReentFilter;

static ReentFilter *rf_from_seek(void *p) { return (ReentFilter *)((BYTE *)p - offsetof(ReentFilter, seek_vtbl)); }
static ReentFilter *rf_from_misc(void *p) { return (ReentFilter *)((BYTE *)p - offsetof(ReentFilter, misc_vtbl)); }

static HRESULT WINAPI rf_qi(void *p, REFIID iid, void **out)
{
    ReentFilter *f = (ReentFilter *)p;
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &kIID_IBaseFilter)) { InterlockedIncrement(&f->refs); *out = f; return S_OK; }
    if (IsEqualGUID(iid, &kIID_IMediaSeeking)) { InterlockedIncrement(&f->refs); *out = &f->seek_vtbl; return S_OK; }
    if (IsEqualGUID(iid, &kIID_IAMFilterMiscFlags)) { InterlockedIncrement(&f->refs); *out = &f->misc_vtbl; return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI rf_addref(void *p) { return (ULONG)InterlockedIncrement(&((ReentFilter *)p)->refs); }
static ULONG WINAPI rf_release(void *p) { return (ULONG)InterlockedDecrement(&((ReentFilter *)p)->refs); }
static HRESULT WINAPI rf_get_clsid(void *p, CLSID *c) { (void)p; memset(c, 0, sizeof *c); return S_OK; }
static HRESULT WINAPI rf_stop(void *p) { (void)p; return S_OK; }
static HRESULT WINAPI rf_pause(void *p) { (void)p; return S_OK; }
static HRESULT WINAPI rf_run(void *p, LONGLONG t) { (void)p; (void)t; return S_OK; }
static HRESULT WINAPI rf_get_state(void *p, DWORD ms, DWORD *s) { (void)p; (void)ms; *s = 0; return S_OK; }
static HRESULT WINAPI rf_set_sync(void *p, void *c) { (void)p; (void)c; return S_OK; }
static HRESULT WINAPI rf_get_sync(void *p, void **c) { (void)p; *c = NULL; return S_OK; }
static HRESULT WINAPI rf_enum_pins(void *p, void **e) { (void)p; *e = NULL; return E_NOTIMPL; }
static HRESULT WINAPI rf_find_pin(void *p, LPCWSTR id, void **pin) { (void)p; (void)id; *pin = NULL; return E_NOTIMPL; }
static HRESULT WINAPI rf_query_info(void *p, void *info) { (void)p; memset(info, 0, 264); return S_OK; }
static HRESULT WINAPI rf_join(void *p, void *g, LPCWSTR name)
{
    ReentFilter *f = (ReentFilter *)p;
    (void)name;
    if (g && f->graph) {
        /* Re-enter IFilterGraph::FindFilterByName from inside JoinFilterGraph (must NOT deadlock!) */
        void *tmp = NULL;
        f->graph->lpVtbl->FindFilterByName(f->graph, L"Missing", &tmp);
        f->reentered_join++;
    }
    return S_OK;
}
static HRESULT WINAPI rf_vendor(void *p, LPWSTR *v) { (void)p; *v = NULL; return E_NOTIMPL; }

static HRESULT WINAPI rf_s_qi(void *p, REFIID i, void **o) { return rf_qi(rf_from_seek(p), i, o); }
static ULONG WINAPI rf_s_ar(void *p) { return rf_addref(rf_from_seek(p)); }
static ULONG WINAPI rf_s_rl(void *p) { return rf_release(rf_from_seek(p)); }
static HRESULT WINAPI rf_s_caps(void *p, DWORD *c) { (void)p; *c = 0x3F; return S_OK; }
static HRESULT WINAPI rf_s_chk(void *p, DWORD *c) { (void)p; (void)c; return S_OK; }
static HRESULT WINAPI rf_s_isfmt(void *p, const GUID *g) { (void)p; return IsEqualGUID(g, &kTIME_FORMAT_MEDIA_TIME) ? S_OK : S_FALSE; }
static HRESULT WINAPI rf_s_qpref(void *p, GUID *g) { (void)p; *g = kTIME_FORMAT_MEDIA_TIME; return S_OK; }
static HRESULT WINAPI rf_s_gfmt(void *p, GUID *g) { (void)p; *g = kTIME_FORMAT_MEDIA_TIME; return S_OK; }
static HRESULT WINAPI rf_s_using(void *p, const GUID *g) { (void)p; return IsEqualGUID(g, &kTIME_FORMAT_MEDIA_TIME) ? S_OK : S_FALSE; }
static HRESULT WINAPI rf_s_sfmt(void *p, const GUID *g) { (void)p; (void)g; return S_OK; }
static HRESULT WINAPI rf_s_dur(void *p, LONGLONG *d) { (void)p; *d = 10000000LL; return S_OK; }
static HRESULT WINAPI rf_s_stop(void *p, LONGLONG *s) { (void)p; *s = 10000000LL; return S_OK; }
static HRESULT WINAPI rf_s_cur(void *p, LONGLONG *c) { (void)p; *c = 0; return S_OK; }
static HRESULT WINAPI rf_s_conv(void *p, LONGLONG *t, const GUID *a, LONGLONG s, const GUID *b) { (void)p; (void)a; (void)b; *t = s; return S_OK; }
static HRESULT WINAPI rf_s_setpos(void *p, LONGLONG *cur, DWORD cf, LONGLONG *stop, DWORD sf)
{
    ReentFilter *f = rf_from_seek(p);
    (void)cur; (void)cf; (void)stop; (void)sf;
    if (f->graph_seek) {
        double rate = 0.0;
        f->graph_seek->lpVtbl->GetRate(f->graph_seek, &rate);
        f->reentered_seek++;
    }
    return S_OK;
}
static HRESULT WINAPI rf_s_getpos(void *p, LONGLONG *c, LONGLONG *s) { (void)p; if (c) *c = 0; if (s) *s = 10000000LL; return S_OK; }
static HRESULT WINAPI rf_s_avail(void *p, LONGLONG *e, LONGLONG *l) { (void)p; if (e) *e = 0; if (l) *l = 10000000LL; return S_OK; }
static HRESULT WINAPI rf_s_srate(void *p, double r) { (void)p; (void)r; return S_OK; }
static HRESULT WINAPI rf_s_grate(void *p, double *r) { (void)p; *r = 1.0; return S_OK; }

static HRESULT WINAPI rf_m_qi(void *p, REFIID i, void **o) { return rf_qi(rf_from_misc(p), i, o); }
static ULONG WINAPI rf_m_ar(void *p) { return rf_addref(rf_from_misc(p)); }
static ULONG WINAPI rf_m_rl(void *p) { return rf_release(rf_from_misc(p)); }
static ULONG WINAPI rf_m_flags(void *p) { (void)p; return 1 /* AM_FILTER_MISC_FLAGS_IS_RENDERER */; }

static void *g_rf_vtbl[] = {
    (void *)rf_qi, (void *)rf_addref, (void *)rf_release, (void *)rf_get_clsid,
    (void *)rf_stop, (void *)rf_pause, (void *)rf_run, (void *)rf_get_state,
    (void *)rf_set_sync, (void *)rf_get_sync, (void *)rf_enum_pins, (void *)rf_find_pin,
    (void *)rf_query_info, (void *)rf_join, (void *)rf_vendor
};
static IMediaSeekingVtbl_t g_rf_seek_vtbl = {
    rf_s_qi, rf_s_ar, rf_s_rl, rf_s_caps, rf_s_chk, rf_s_isfmt, rf_s_qpref, rf_s_gfmt,
    rf_s_using, rf_s_sfmt, rf_s_dur, rf_s_stop, rf_s_cur, rf_s_conv, rf_s_setpos,
    rf_s_getpos, rf_s_avail, rf_s_srate, rf_s_grate
};
static void *g_rf_misc_vtbl[] = { (void *)rf_m_qi, (void *)rf_m_ar, (void *)rf_m_rl, (void *)rf_m_flags };

typedef HRESULT (WINAPI *pKsGetMediaTypeCount)(HANDLE, ULONG, ULONG *);
typedef HRESULT (WINAPI *pKsGetMultiplePinFactoryItems)(HANDLE, ULONG, ULONG, void **);

static void test_dshow_prop_id_and_reentrant_graph(void)
{
    /* P2-U1: E_PROP_ID_UNSUPPORTED == 0x80070490 (ERROR_NOT_FOUND) */
    HMODULE ks = LoadLibraryA("ksproxy.ax");
    CHECK(ks != NULL, "LoadLibraryA(ksproxy.ax)");
    if (ks) {
        pKsGetMediaTypeCount f_cnt = (pKsGetMediaTypeCount)GetProcAddress(ks, "KsGetMediaTypeCount");
        pKsGetMultiplePinFactoryItems f_items = (pKsGetMultiplePinFactoryItems)GetProcAddress(ks, "KsGetMultiplePinFactoryItems");
        CHECK(f_cnt && f_items, "KsGetMediaTypeCount/KsGetMultiplePinFactoryItems resolved");
        if (f_cnt && f_items) {
            ULONG cnt = 99;
            void *items = (void *)(uintptr_t)0x1234;
            HRESULT hr1 = f_cnt((HANDLE)(uintptr_t)0x100, 0, &cnt);
            HRESULT hr2 = f_items((HANDLE)(uintptr_t)0x100, 0, 0, &items);
            CHECK(hr1 == (HRESULT)0x80070490, "KsGetMediaTypeCount -> 0x%08lx (want 0x80070490)", (unsigned long)hr1);
            CHECK(hr2 == (HRESULT)0x80070490, "KsGetMultiplePinFactoryItems -> 0x%08lx (want 0x80070490)", (unsigned long)hr2);
        }
        FreeLibrary(ks);
    }

    /* P2-L2: FilterGraph AddFilter / SetPositions / RemoveFilter re-entrancy */
    IFilterGraph_t *fg = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_FilterGraph, NULL, CLSCTX_INPROC_SERVER, &kIID_IFilterGraph, (void **)&fg);
    CHECK(hr == S_OK && fg != NULL, "CoCreateInstance(FilterGraph) -> 0x%08lx", (unsigned long)hr);
    if (!fg) return;

    IMediaSeeking_t *ms = NULL;
    hr = fg->lpVtbl->QueryInterface(fg, &kIID_IMediaSeeking, (void **)&ms);
    CHECK(hr == S_OK && ms != NULL, "QI(IMediaSeeking) -> 0x%08lx", (unsigned long)hr);

    ReentFilter rf = { g_rf_vtbl, &g_rf_seek_vtbl, g_rf_misc_vtbl, 1, fg, ms, 0, 0 };
    hr = fg->lpVtbl->AddFilter(fg, &rf, L"ReentRend");
    CHECK(hr == S_OK && rf.reentered_join == 1, "AddFilter re-entrant JoinFilterGraph -> 0x%08lx (%d)", (unsigned long)hr, rf.reentered_join);

    if (ms) {
        LONGLONG pos = 5000000LL;
        hr = ms->lpVtbl->SetPositions(ms, &pos, 1 /* AM_SEEKING_AbsolutePositioning */, NULL, 0);
        CHECK(hr == S_OK && rf.reentered_seek == 1, "SetPositions re-entrant -> 0x%08lx (%d)", (unsigned long)hr, rf.reentered_seek);
        ms->lpVtbl->Release(ms);
    }
    hr = fg->lpVtbl->RemoveFilter(fg, &rf);
    CHECK(hr == S_OK, "RemoveFilter -> 0x%08lx", (unsigned long)hr);
    fg->lpVtbl->Release(fg);
    CHECK(rf.refs == 1, "ReentFilter refcount back to 1 (got %ld)", rf.refs);
}

/* ================================================================ 6. MF NamedPropertyStore, SinkActivate, Session (P2-L3, L6, L7) */

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetNamedValue)(void *, LPCWSTR, PROPVARIANT *);
    HRESULT (WINAPI *SetNamedValue)(void *, LPCWSTR, const PROPVARIANT *);
    HRESULT (WINAPI *GetNameCount)(void *, DWORD *);
    HRESULT (WINAPI *GetNameAt)(void *, DWORD, BSTR *);
} INamedPropertyStoreVtbl_t;
typedef struct { INamedPropertyStoreVtbl_t *lpVtbl; } INamedPropertyStore_t;

typedef struct {
    void *lpVtbl;
    LONG refs;
    INamedPropertyStore_t *store;
    int reentered;
} ReentUnk;

static const GUID kIID_IMFSampleGrabberSinkCallback = { 0x8c7b80bf, 0xee42, 0x4b59, { 0xb1,0xdf,0x55,0x66,0x8e,0x1b,0xdc,0xa8 } };
static HRESULT WINAPI ru_qi(void *p, REFIID i, void **o)
{
    if (IsEqualGUID(i, &IID_IUnknown) || IsEqualGUID(i, &kIID_IMFSampleGrabberSinkCallback)) {
        InterlockedIncrement(&((ReentUnk *)p)->refs); *o = p; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static HRESULT WINAPI sg_cb_ok(void *p) { (void)p; return S_OK; }
static HRESULT WINAPI sg_cb_clock2(void *p, LONGLONG a, LONGLONG b) { (void)p; (void)a; (void)b; return S_OK; }
static HRESULT WINAPI sg_cb_clock1(void *p, LONGLONG a) { (void)p; (void)a; return S_OK; }
static HRESULT WINAPI sg_cb_rate(void *p, LONGLONG a, float r) { (void)p; (void)a; (void)r; return S_OK; }
static HRESULT WINAPI sg_cb_sample(void *p, REFGUID g, DWORD f, LONGLONG t, LONGLONG d, const BYTE *b, DWORD n) { (void)p; (void)g; (void)f; (void)t; (void)d; (void)b; (void)n; return S_OK; }
static ULONG WINAPI ru_addref(void *p)
{
    ReentUnk *u = (ReentUnk *)p;
    ULONG r = (ULONG)InterlockedIncrement(&u->refs);
    /* On GetNamedValue's PropVariantCopy, re-enter GetNamedValue on the SAME non-recursive store! */
    if (u->store && !u->reentered) {
        u->reentered = 1;
        PROPVARIANT pv2;
        memset(&pv2, 0, sizeof pv2);
        u->store->lpVtbl->GetNamedValue(u->store, L"other", &pv2);
    }
    return r;
}
static ULONG WINAPI ru_release(void *p) { return (ULONG)InterlockedDecrement(&((ReentUnk *)p)->refs); }
static void *g_ru_vtbl[] = {
    (void *)ru_qi, (void *)ru_addref, (void *)ru_release,
    (void *)sg_cb_clock2, (void *)sg_cb_clock1, (void *)sg_cb_clock1, (void *)sg_cb_clock2, (void *)sg_cb_rate,
    (void *)sg_cb_ok, (void *)sg_cb_sample, (void *)sg_cb_ok
};

static const GUID kIID_IMFMediaSink = { 0x6ef2a660, 0x47c0, 0x4666, { 0xb1,0x3d,0xcb,0xb7,0x17,0xf2,0xfa,0x2c } };
typedef HRESULT (WINAPI *pMFStartup)(ULONG, DWORD);
typedef HRESULT (WINAPI *pMFShutdown)(void);
typedef HRESULT (WINAPI *pCreateNamedPropertyStore)(INamedPropertyStore_t **);
typedef HRESULT (WINAPI *pMFCreateMediaType)(void **);
typedef HRESULT (WINAPI *pMFCreateSampleGrabberSinkActivate)(void *, void *, void **);
typedef HRESULT (WINAPI *pMFCreateMediaSession)(void *, void **);

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetItem)(void *, REFGUID, void *); /* ... skip to ActivateObject */
} IMFActivateStub_t;

typedef HRESULT (WINAPI *pActivateObject)(void *, REFIID, void **);
typedef HRESULT (WINAPI *pShutdownObject)(void *);

static void test_mf_named_propstore_sink_activate_and_session(void)
{
    HMODULE mfplat = LoadLibraryA("mfplat.dll");
    HMODULE mf = LoadLibraryA("mf.dll");
    CHECK(mfplat && mf, "LoadLibraryA(mfplat.dll, mf.dll)");
    if (!mfplat || !mf) return;

    pMFStartup mf_start = (pMFStartup)GetProcAddress(mfplat, "MFStartup");
    pMFShutdown mf_shut = (pMFShutdown)GetProcAddress(mfplat, "MFShutdown");
    CHECK(mf_start && mf_shut && mf_start(0x00020070, 0) == S_OK, "MFStartup");

    /* P2-L6: NamedPropertyStore::GetNamedValue re-entrant COM AddRef */
    pCreateNamedPropertyStore mk_nps = (pCreateNamedPropertyStore)GetProcAddress(mf, "CreateNamedPropertyStore");
    CHECK(mk_nps != NULL, "CreateNamedPropertyStore resolved");
    if (mk_nps) {
        INamedPropertyStore_t *st = NULL;
        HRESULT hr = mk_nps(&st);
        CHECK(hr == S_OK && st != NULL, "CreateNamedPropertyStore -> 0x%08lx", (unsigned long)hr);
        if (st) {
            ReentUnk ru = { g_ru_vtbl, 1, NULL, 0 };
            PROPVARIANT pv;
            memset(&pv, 0, sizeof pv);
            pv.vt = VT_UNKNOWN;
            pv.punkVal = (IUnknown *)&ru;
            hr = st->lpVtbl->SetNamedValue(st, L"obj", &pv);
            CHECK(hr == S_OK && ru.refs == 2, "SetNamedValue(VT_UNKNOWN) -> 0x%08lx (refs=%ld)", (unsigned long)hr, ru.refs);

            ru.store = st;
            PROPVARIANT out;
            memset(&out, 0, sizeof out);
            hr = st->lpVtbl->GetNamedValue(st, L"obj", &out);
            CHECK(hr == S_OK && ru.reentered == 1 && out.vt == VT_UNKNOWN && out.punkVal == (IUnknown *)&ru,
                  "GetNamedValue re-entrant AddRef -> 0x%08lx (reentered=%d)", (unsigned long)hr, ru.reentered);
            if (out.vt == VT_UNKNOWN && out.punkVal) out.punkVal->lpVtbl->Release(out.punkVal);
            st->lpVtbl->Release(st);
            CHECK(ru.refs == 1, "ReentUnk refs back to 1 (got %ld)", ru.refs);
        }
    }

    /* P2-L7: SinkActivate::ActivateObject / ShutdownObject */
    pMFCreateMediaType mk_mt = (pMFCreateMediaType)GetProcAddress(mfplat, "MFCreateMediaType");
    pMFCreateSampleGrabberSinkActivate mk_sg = (pMFCreateSampleGrabberSinkActivate)GetProcAddress(mf, "MFCreateSampleGrabberSinkActivate");
    if (mk_mt && mk_sg) {
        void *mt = NULL;
        if (mk_mt(&mt) == S_OK && mt) {
            /* Dummy callback with minimal IUnknown/IMFSampleGrabberSinkCallback */
            ReentUnk dummy_cb = { g_ru_vtbl, 1, NULL, 1 };
            void *act = NULL;
            HRESULT hr = mk_sg(mt, &dummy_cb, &act);
            CHECK(hr == S_OK && act != NULL, "MFCreateSampleGrabberSinkActivate -> 0x%08lx", (unsigned long)hr);
            if (act) {
                void **vtbl = *(void ***)act;
                /* IMFActivate inherits IMFAttributes (33 methods: 3 IUnknown + 30 IMFAttributes), so ActivateObject is slot 33, ShutdownObject is slot 34 */
                pActivateObject fn_act = (pActivateObject)vtbl[33];
                pShutdownObject fn_sh  = (pShutdownObject)vtbl[34];
                void *sink = NULL;
                hr = fn_act(act, &kIID_IMFMediaSink, &sink);
                CHECK(hr == S_OK && sink != NULL, "SinkActivate::ActivateObject -> 0x%08lx", (unsigned long)hr);
                if (sink) ((IUnknown *)sink)->lpVtbl->Release((IUnknown *)sink);
                CHECK(fn_sh(act) == S_OK, "SinkActivate::ShutdownObject");
                sink = NULL;
                hr = fn_act(act, &kIID_IMFMediaSink, &sink);
                CHECK(hr == (HRESULT)0xC00D3E85 /* MF_E_SHUTDOWN */, "SinkActivate after Shutdown -> 0x%08lx", (unsigned long)hr);
                ((IUnknown *)act)->lpVtbl->Release((IUnknown *)act);
            }
            ((IUnknown *)mt)->lpVtbl->Release((IUnknown *)mt);
        }
    }

    /* P2-L3: MFCreateMediaSession lifecycle (actor drain + unlocked Shutdown) */
    pMFCreateMediaSession mk_sess = (pMFCreateMediaSession)GetProcAddress(mf, "MFCreateMediaSession");
    if (mk_sess) {
        void *sess = NULL;
        HRESULT hr = mk_sess(NULL, &sess);
        CHECK(hr == S_OK && sess != NULL, "MFCreateMediaSession -> 0x%08lx", (unsigned long)hr);
        if (sess) {
            void **vtbl = *(void ***)sess;
            /* IMFMediaSession: 0-2 IUnknown, 3-6 IMFMediaEventGenerator, 7 SetTopology, 8 ClearTopologies,
             * 9 Start, 10 Pause, 11 Stop, 12 Close, 13 Shutdown, 14 GetClock, 15 GetSessionCapabilities */
            HRESULT (WINAPI *fn_clear)(void *) = (HRESULT (WINAPI *)(void *))vtbl[8];
            HRESULT (WINAPI *fn_shut)(void *) = (HRESULT (WINAPI *)(void *))vtbl[13];
            HRESULT (WINAPI *fn_clock)(void *, void **) = (HRESULT (WINAPI *)(void *, void **))vtbl[14];
            HRESULT (WINAPI *fn_caps)(void *, DWORD *) = (HRESULT (WINAPI *)(void *, DWORD *))vtbl[15];
            void *clk = NULL;
            DWORD caps = 0;
            CHECK(fn_clock(sess, &clk) == S_OK && clk != NULL, "Session::GetClock");
            if (clk) ((IUnknown *)clk)->lpVtbl->Release((IUnknown *)clk);
            CHECK(fn_caps(sess, &caps) == S_OK && (caps & 1), "Session::GetSessionCapabilities (0x%lx)", (unsigned long)caps);
            CHECK(fn_clear(sess) == S_OK, "Session::ClearTopologies");
            Sleep(20);
            CHECK(fn_shut(sess) == S_OK, "Session::Shutdown");
            CHECK(fn_shut(sess) == (HRESULT)0xC00D3E85 /* MF_E_SHUTDOWN */, "Session::Shutdown twice");
            ((IUnknown *)sess)->lpVtbl->Release((IUnknown *)sess);
        }
    }

    mf_shut();
    FreeLibrary(mf);
    FreeLibrary(mfplat);
}

/* ================================================================ 7. ddraw AddRef/Release & marshal O(1) churn (P2-P3, P2-P7) */

static const GUID kIID_IDirectDraw7 = { 0x15e65ec0, 0x3b9c, 0x11d2, { 0xb9,0x2f,0x00,0x60,0x97,0x97,0xea,0x5b } };
typedef HRESULT (WINAPI *pDirectDrawCreateEx)(GUID *, void **, REFIID, IUnknown *);

typedef struct {
    void *lpVtbl;
    LONG refs;
} SimpleObj;

static HRESULT WINAPI so_qi(void *p, REFIID i, void **o)
{
    if (IsEqualGUID(i, &IID_IUnknown)) { InterlockedIncrement(&((SimpleObj *)p)->refs); *o = p; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI so_addref(void *p) { return (ULONG)InterlockedIncrement(&((SimpleObj *)p)->refs); }
static ULONG WINAPI so_release(void *p) { return (ULONG)InterlockedDecrement(&((SimpleObj *)p)->refs); }
static void *g_so_vtbl[] = { (void *)so_qi, (void *)so_addref, (void *)so_release };

static void test_ddraw_and_marshal_o1(void)
{
    HMODULE dd = LoadLibraryA("ddraw.dll");
    if (dd) {
        pDirectDrawCreateEx mk_dd = (pDirectDrawCreateEx)GetProcAddress(dd, "DirectDrawCreateEx");
        if (mk_dd) {
            IUnknown *dd7 = NULL;
            HRESULT hr = mk_dd(NULL, (void **)&dd7, &kIID_IDirectDraw7, NULL);
            CHECK(hr == S_OK && dd7 != NULL, "DirectDrawCreateEx -> 0x%08lx", (unsigned long)hr);
            if (dd7) {
                ULONG r1 = dd7->lpVtbl->AddRef(dd7);
                ULONG r2 = dd7->lpVtbl->Release(dd7);
                ULONG r3 = dd7->lpVtbl->Release(dd7);
                CHECK(r1 == 2 && r2 == 1 && r3 == 0, "DD7 AddRef/Release (%lu, %lu, %lu)", r1, r2, r3);
            }
        }
        FreeLibrary(dd);
    }

    /* P2-P7: O(1) cookie_idx + swap-and-pop across 96 NORMAL + 32 TABLESTRONG entries */
    SimpleObj objs[32];
    IStream *stms[128];
    memset(stms, 0, sizeof stms);
    for (int i = 0; i < 32; i++) { objs[i].lpVtbl = g_so_vtbl; objs[i].refs = 1; }

    for (int i = 0; i < 128; i++) {
        HRESULT hr = CreateStreamOnHGlobal(NULL, TRUE, &stms[i]);
        CHECK(hr == S_OK && stms[i] != NULL, "CreateStreamOnHGlobal #%d", i);
        if (!stms[i]) continue;
        DWORD fl = (i < 96) ? MSHLFLAGS_NORMAL : MSHLFLAGS_TABLESTRONG;
        hr = CoMarshalInterface(stms[i], &IID_IUnknown, (IUnknown *)&objs[i % 32], MSHCTX_INPROC, NULL, fl);
        CHECK(hr == S_OK, "CoMarshalInterface #%d -> 0x%08lx", i, (unsigned long)hr);
    }

    /* Unmarshal in scrambled order to exercise swap-and-pop index updates */
    LARGE_INTEGER zero = {0};
    for (int k = 0; k < 128; k++) {
        int i = (k * 37) % 128;
        if (!stms[i]) continue;
        stms[i]->lpVtbl->Seek(stms[i], zero, STREAM_SEEK_SET, NULL);
        IUnknown *u = NULL;
        HRESULT hr = CoUnmarshalInterface(stms[i], &IID_IUnknown, (void **)&u);
        CHECK(hr == S_OK && u == (IUnknown *)&objs[i % 32], "CoUnmarshalInterface #%d -> 0x%08lx", i, (unsigned long)hr);
        if (u) u->lpVtbl->Release(u);
    }
    /* Release TABLESTRONG entries */
    for (int i = 96; i < 128; i++) {
        if (!stms[i]) continue;
        stms[i]->lpVtbl->Seek(stms[i], zero, STREAM_SEEK_SET, NULL);
        HRESULT hr = CoReleaseMarshalData(stms[i]);
        CHECK(hr == S_OK, "CoReleaseMarshalData #%d -> 0x%08lx", i, (unsigned long)hr);
    }
    for (int i = 0; i < 128; i++) if (stms[i]) stms[i]->lpVtbl->Release(stms[i]);
    for (int i = 0; i < 32; i++) {
        CHECK(objs[i].refs == 1, "Marshal obj[%d] refcount back to 1 (got %ld)", i, objs[i].refs);
    }
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx -> 0x%08lx", (unsigned long)hr);

    test_oleaut32_safearray_probes();
    test_shlwapi_fdsa_and_strpath();
    test_mxwriter_forged_bstr();
    test_msi_set_state_and_enum_patches();
    test_dshow_prop_id_and_reentrant_graph();
    test_mf_named_propstore_sink_activate_and_session();
    test_ddraw_and_marshal_o1();

    CoUninitialize();
    if (g_fails == 0) {
        printf("WAVE_1315_TRACK4_PASS2_AUDIT OK\n");
        return 0;
    }
    printf("WAVE_1315_TRACK4_PASS2_AUDIT FAILED (%d failures)\n", g_fails);
    return 1;
}
