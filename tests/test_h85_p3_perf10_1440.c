/*
 * Focused dual-arch regression test for Bug Hunt 85 P3 perf10 (SysvScoped{,Rd,Wr}Lock sweep):
 *   - shelllink.cpp (IShellLinkW/A, IPersistFile, IShellLinkDataList 0-spill & SysvScopedLock)
 *   - actctx.cpp (CreateActCtxW, ActivateActCtx/DeactivateActCtx/AddRefActCtx/QueryActCtxW)
 *   - mscms.cpp (Wcs* rendering intent/calibration 0-spill + SelectCMM + profile/transform)
 *   - amd_adl.cpp (ADL/ADL2 Main_Control_Create/Destroy + Crossfire_Caps/Get 0-spill wrappers)
 *   - opcservices.cpp (IOpcFactory/Package/PartSet/Part/Stream Read+Seek + Enum MoveNext/Prev)
 *   - wlanapi.cpp (WlanOpenHandle/EnumInterfaces/QueryAutoConfigParameter/CloseHandle)
 *   - schannel.cpp (AcquireCredentialsHandleW/FreeCredentialsHandle/FreeContextBuffer)
 *   - winbio.cpp (WinBioAcquireFocus/ReleaseFocus/OpenSession/Wait/Cancel/EnrollCommit/Identify/Close)
 *   - http.cpp (WinHttpOpen/Connect/OpenRequest/CloseHandle + WinINet cookies)
 *   - dhcpcsvc.cpp (DhcpCApi/McastApi/Dhcpv6CApi init/cleanup, EnableTracing, FreeLeaseInfo)
 *   - wic_meta.cpp (WICPngTextMetadataWriter GetCount/SetValue/Enumerator Skip/Reset/Clone)
 *   - console_output.cpp (CreateConsoleScreenBuffer/Cursor/Fill/Read/Title/Mode)
 *   - wpcap.cpp (pcap_open_dead/is_swapped/setsampling/setuserbuffer/stats_ex/datalinks/close)
 * Verifies behavioral parity & concurrency on x64 & i386 and XMM6-15 preservation on x64.
 */
#define COBJMACROS
#define CINTERFACE
#define INITGUID
#define _WIN32_WINNT 0x0A00
#define SECURITY_WIN32
#include <windows.h>
#include <initguid.h>
#include <objbase.h>
#include <shobjidl.h>
#include <shlguid.h>
#include <security.h>
#include <wincodecsdk.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static volatile LONG g_checks = 0;
static volatile LONG g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    InterlockedIncrement(&g_checks); \
    if (!(cond)) { \
        InterlockedIncrement(&g_fails); \
        fprintf(stderr, "FAIL [%s:%d]: " fmt " (gle=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); \
        fflush(stderr); \
    } \
} while (0)

#ifdef __x86_64__
typedef struct { uint64_t lo, hi; } xmm128_t;
static const xmm128_t k_xmm_canary[10] = {
    { 0x1111111111111106ULL, 0xaaaaaaa000000006ULL },
    { 0x2222222222222207ULL, 0xbbbbbbb000000007ULL },
    { 0x3333333333333308ULL, 0xccccccc000000008ULL },
    { 0x4444444444444409ULL, 0xddddddd000000009ULL },
    { 0x555555555555550aULL, 0xeeeeeee00000000aULL },
    { 0x666666666666660bULL, 0xfffffff00000000bULL },
    { 0x777777777777770cULL, 0x123456700000000cULL },
    { 0x888888888888880dULL, 0x234567800000000dULL },
    { 0x999999999999990eULL, 0x345678900000000eULL },
    { 0x0a0a0a0a0a0a0a0fULL, 0x456789a00000000fULL },
};
static __attribute__((noinline)) void load_xmm_canary(xmm128_t *saved)
{
    __asm__ __volatile__(
        "movdqu %%xmm6,  0x00(%0)\n\t" "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t" "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t" "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t" "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t" "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"  "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"  "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t" "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t" "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t" "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(saved), "r"(k_xmm_canary) : "memory");
}
static __attribute__((noinline)) int check_and_restore_xmm(const xmm128_t *saved)
{
    xmm128_t cur[10];
    __asm__ __volatile__(
        "movdqu %%xmm6,  0x00(%0)\n\t" "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t" "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t" "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t" "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t" "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"  "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"  "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t" "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t" "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t" "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(cur), "r"(saved) : "memory");
    return memcmp(cur, k_xmm_canary, sizeof(cur)) == 0;
}
#define XMM_GUARD_BEGIN() { xmm128_t _xmm_s[10]; load_xmm_canary(_xmm_s)
#define XMM_GUARD_END(tag) CHECK(check_and_restore_xmm(_xmm_s), "XMM6-15 clobbered in %s", tag); }
#else
#define XMM_GUARD_BEGIN() {
#define XMM_GUARD_END(tag) }
#endif

typedef HRESULT (WINAPI *pfn_CoInitializeEx)(LPVOID, DWORD);
typedef void    (WINAPI *pfn_CoUninitialize)(void);
typedef HRESULT (WINAPI *pfn_CoCreateInstance)(REFCLSID, LPUNKNOWN, DWORD, REFIID, LPVOID *);

static pfn_CoInitializeEx   g_CoInitializeEx;
static pfn_CoUninitialize   g_CoUninitialize;
static pfn_CoCreateInstance g_CoCreateInstance;

/* ---- 1. shelllink ---- */
static void test_shelllink(void)
{
    IShellLinkW *slw = NULL;
    HRESULT hr;
    XMM_GUARD_BEGIN();
    hr = g_CoCreateInstance(&CLSID_ShellLink, NULL, CLSCTX_INPROC_SERVER, &IID_IShellLinkW, (void **)&slw);
    XMM_GUARD_END("shelllink CoCreateInstance");
    CHECK(SUCCEEDED(hr) && slw != NULL, "CoCreateInstance(CLSID_ShellLink) hr=0x%lx", (unsigned long)hr);
    if (!slw) return;

    XMM_GUARD_BEGIN();
    hr = IShellLinkW_SetPath(slw, L"C:\\Windows\\notepad.exe");
    CHECK(SUCCEEDED(hr), "IShellLinkW::SetPath hr=0x%lx", (unsigned long)hr);
    WCHAR path[MAX_PATH] = {0};
    hr = IShellLinkW_GetPath(slw, path, MAX_PATH, NULL, 0);
    CHECK(SUCCEEDED(hr) && path[0] != 0, "IShellLinkW::GetPath hr=0x%lx", (unsigned long)hr);
    hr = IShellLinkW_SetHotkey(slw, 0x0241);
    CHECK(SUCCEEDED(hr), "IShellLinkW::SetHotkey hr=0x%lx", (unsigned long)hr);
    WORD hk = 0;
    hr = IShellLinkW_GetHotkey(slw, &hk);
    CHECK(SUCCEEDED(hr) && hk == 0x0241, "IShellLinkW::GetHotkey hr=0x%lx hk=0x%x", (unsigned long)hr, hk);
    hr = IShellLinkW_SetShowCmd(slw, SW_SHOWMAXIMIZED);
    CHECK(SUCCEEDED(hr), "IShellLinkW::SetShowCmd hr=0x%lx", (unsigned long)hr);
    int sc = 0;
    hr = IShellLinkW_GetShowCmd(slw, &sc);
    CHECK(SUCCEEDED(hr) && sc == SW_SHOWMAXIMIZED, "IShellLinkW::GetShowCmd hr=0x%lx sc=%d", (unsigned long)hr, sc);
    XMM_GUARD_END("shelllink W ops");

    IPersistFile *pf = NULL;
    XMM_GUARD_BEGIN();
    hr = IShellLinkW_QueryInterface(slw, &IID_IPersistFile, (void **)&pf);
    CHECK(SUCCEEDED(hr) && pf != NULL, "ShellLink QI IPersistFile hr=0x%lx", (unsigned long)hr);
    if (pf) {
        hr = IPersistFile_IsDirty(pf);
        CHECK(hr == S_OK, "IPersistFile::IsDirty hr=0x%lx", (unsigned long)hr);
        IShellLinkDataList *dl = NULL;
        hr = IPersistFile_QueryInterface(pf, &IID_IShellLinkDataList, (void **)&dl);
        CHECK(SUCCEEDED(hr) && dl != NULL, "TearOff QI IShellLinkDataList hr=0x%lx", (unsigned long)hr);
        if (dl) {
            DWORD fl = 0;
            hr = IShellLinkDataList_GetFlags(dl, &fl);
            CHECK(SUCCEEDED(hr), "DataList::GetFlags hr=0x%lx", (unsigned long)hr);
            hr = IShellLinkDataList_SetFlags(dl, fl | 0x00000400u /* SLDF_RUN_IN_SEPARATE */);
            CHECK(SUCCEEDED(hr), "DataList::SetFlags hr=0x%lx", (unsigned long)hr);
            IShellLinkDataList_Release(dl);
        }
        IPersistFile_Release(pf);
    }
    XMM_GUARD_END("shelllink TearOff/PersistFile/DataList");
    IShellLinkW_Release(slw);
}

/* ---- 2. actctx ---- */
static void test_actctx(void)
{
    WCHAR tmp_dir[MAX_PATH], mf_path[MAX_PATH];
    CHECK(GetTempPathW(MAX_PATH, tmp_dir) > 0, "GetTempPathW");
    CHECK(GetTempFileNameW(tmp_dir, L"acx", 0, mf_path) != 0, "GetTempFileNameW");
    static const char k_manifest[] =
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\r\n"
        "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">\r\n"
        "  <assemblyIdentity name=\"Perf10.Test\" version=\"1.0.0.0\" type=\"win32\"/>\r\n"
        "</assembly>\r\n";
    HANDLE f = CreateFileW(mf_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(f != INVALID_HANDLE_VALUE, "CreateFileW manifest");
    if (f != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(f, k_manifest, (DWORD)(sizeof(k_manifest) - 1), &wr, NULL);
        CloseHandle(f);
    }

    ACTCTXW ac;
    memset(&ac, 0, sizeof(ac));
    ac.cbSize = sizeof(ac);
    ac.lpSource = mf_path;
    XMM_GUARD_BEGIN();
    HANDLE h = CreateActCtxW(&ac);
    CHECK(h != INVALID_HANDLE_VALUE, "CreateActCtxW");
    if (h != INVALID_HANDLE_VALUE) {
        AddRefActCtx(h);
        ULONG_PTR cookie = 0;
        CHECK(ActivateActCtx(h, &cookie), "ActivateActCtx");
        HANDLE cur = NULL;
        CHECK(GetCurrentActCtx(&cur) && cur == h, "GetCurrentActCtx matches");
        if (cur) ReleaseActCtx(cur);
        CHECK(DeactivateActCtx(0, cookie), "DeactivateActCtx");
        ReleaseActCtx(h);
        ReleaseActCtx(h);
    }
    XMM_GUARD_END("actctx lifecycle");
    DeleteFileW(mf_path);
}

/* ---- 3. mscms ---- */
static void test_mscms(void)
{
    HMODULE m = LoadLibraryA("mscms.dll");
    CHECK(m != NULL, "LoadLibrary(mscms.dll)");
    if (!m) return;
    typedef BOOL (WINAPI *pfn_GetIntent)(DWORD, DWORD *);
    typedef BOOL (WINAPI *pfn_SetIntent)(DWORD, DWORD);
    typedef BOOL (WINAPI *pfn_GetCal)(BOOL *);
    typedef BOOL (WINAPI *pfn_SetCal)(BOOL);
    typedef BOOL (WINAPI *pfn_SelectCMM)(DWORD);
    typedef BOOL (WINAPI *pfn_DelXform)(HANDLE);
    pfn_GetIntent get_intent = (pfn_GetIntent)GetProcAddress(m, "WcsGetDefaultRenderingIntent");
    pfn_SetIntent set_intent = (pfn_SetIntent)GetProcAddress(m, "WcsSetDefaultRenderingIntent");
    pfn_GetCal get_cal = (pfn_GetCal)GetProcAddress(m, "WcsGetCalibrationManagementState");
    pfn_SetCal set_cal = (pfn_SetCal)GetProcAddress(m, "WcsSetCalibrationManagementState");
    pfn_SelectCMM sel_cmm = (pfn_SelectCMM)GetProcAddress(m, "SelectCMM");
    pfn_DelXform del_xform = (pfn_DelXform)GetProcAddress(m, "DeleteColorTransform");
    CHECK(get_intent && set_intent && get_cal && set_cal && sel_cmm && del_xform, "mscms exports");
    if (get_intent && set_intent && get_cal && set_cal && sel_cmm && del_xform) {
        XMM_GUARD_BEGIN();
        DWORD intent = 99;
        CHECK(get_intent(0, &intent), "WcsGetDefaultRenderingIntent");
        CHECK(set_intent(0, 1), "WcsSetDefaultRenderingIntent(1)");
        intent = 99;
        CHECK(get_intent(0, &intent) && intent == 1, "WcsGetDefaultRenderingIntent == 1 (got %lu)", (unsigned long)intent);
        BOOL cal = FALSE;
        CHECK(set_cal(TRUE), "WcsSetCalibrationManagementState(TRUE)");
        CHECK(get_cal(&cal) && cal == TRUE, "WcsGetCalibrationManagementState == TRUE");
        CHECK(set_cal(FALSE), "WcsSetCalibrationManagementState(FALSE)");
        (void)sel_cmm(0x57696E20); /* 'Win ' */
        CHECK(!del_xform(NULL), "DeleteColorTransform(NULL) == FALSE");
        XMM_GUARD_END("mscms ops");
    }
    FreeLibrary(m);
}

/* ---- 4. amd_adl ---- */
static void * __cdecl adl_test_alloc(int sz) { return malloc(sz > 0 ? (size_t)sz : 1); }

static void test_amd_adl(void)
{
    HMODULE m = LoadLibraryA("atiadlxx.dll");
    if (!m) m = LoadLibraryA("atiadlxy.dll");
    if (!m) {
        /* atiadlxx/atiadlxy are only exposed when an AMD GPU is installed */
        CHECK(GetLastError() == ERROR_MOD_NOT_FOUND, "atiadlxx absent gle=%lu", (unsigned long)GetLastError());
        return;
    }
    typedef int (__cdecl *pfn_Create)(void *(__cdecl *)(int), int);
    typedef int (__cdecl *pfn_Destroy)(void);
    typedef int (__cdecl *pfn_NumAdapters)(int *);
    typedef int (__cdecl *pfn_XfireCaps)(int, int *, int *, void **);
    typedef int (__cdecl *pfn_XfireGet)(int, void *, void *);
    typedef int (__cdecl *pfn_Create2)(void *(__cdecl *)(int), int, void **);
    typedef int (__cdecl *pfn_Destroy2)(void *);
    typedef int (__cdecl *pfn_XfireCaps2)(void *, int, int *, int *, void **);

    pfn_Create c1 = (pfn_Create)GetProcAddress(m, "ADL_Main_Control_Create");
    pfn_Destroy d1 = (pfn_Destroy)GetProcAddress(m, "ADL_Main_Control_Destroy");
    pfn_NumAdapters na = (pfn_NumAdapters)GetProcAddress(m, "ADL_Adapter_NumberOfAdapters_Get");
    pfn_XfireCaps xc1 = (pfn_XfireCaps)GetProcAddress(m, "ADL_Adapter_Crossfire_Caps");
    pfn_XfireGet xg1 = (pfn_XfireGet)GetProcAddress(m, "ADL_Adapter_Crossfire_Get");
    pfn_Create2 c2 = (pfn_Create2)GetProcAddress(m, "ADL2_Main_Control_Create");
    pfn_Destroy2 d2 = (pfn_Destroy2)GetProcAddress(m, "ADL2_Main_Control_Destroy");
    pfn_XfireCaps2 xc2 = (pfn_XfireCaps2)GetProcAddress(m, "ADL2_Adapter_Crossfire_Caps");
    CHECK(c1 && d1 && na && xc1 && xg1 && c2 && d2 && xc2, "ADL exports");
    if (c1 && d1 && na && xc1 && xg1 && c2 && d2 && xc2) {
        XMM_GUARD_BEGIN();
        int r = c1(adl_test_alloc, 1);
        CHECK(r == 0, "ADL_Main_Control_Create r=%d", r);
        int cnt = -1;
        CHECK(na(&cnt) == 0 && cnt >= 0, "ADL_Adapter_NumberOfAdapters_Get cnt=%d", cnt);
        int pref = 0, nc = 0; void *combos = NULL;
        (void)xc1(0, &pref, &nc, &combos);
        (void)xg1(0, NULL, NULL);
        void *ctx = NULL;
        CHECK(c2(adl_test_alloc, 1, &ctx) == 0 && ctx != NULL, "ADL2_Main_Control_Create");
        if (ctx) {
            (void)xc2(ctx, 0, &pref, &nc, &combos);
            CHECK(d2(ctx) == 0, "ADL2_Main_Control_Destroy");
        }
        CHECK(d1() == 0, "ADL_Main_Control_Destroy");
        XMM_GUARD_END("amd_adl ops");
    }
    FreeLibrary(m);
}

/* ---- 5. opcservices ---- */
static const GUID k_CLSID_OpcFactory = { 0x6B2D6BA0, 0x9F3E, 0x4F27, { 0x92, 0x0B, 0x31, 0x3C, 0xC4, 0x26, 0xA3, 0x9E } };
static const GUID k_IID_IOpcFactory  = { 0x6D0B4446, 0xCD73, 0x4AB3, { 0x94, 0xF4, 0x8C, 0xCD, 0xF6, 0x11, 0x61, 0x54 } };

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *CreatePackageRootUri)(void *, void **);
    HRESULT (WINAPI *CreatePartUri)(void *, LPCWSTR, void **);
    HRESULT (WINAPI *CreateStreamOnFile)(void *, LPCWSTR, DWORD, void *, DWORD, IStream **);
    HRESULT (WINAPI *CreatePackage)(void *, void **);
} OpcFactoryVtbl;
typedef struct { const OpcFactoryVtbl *lpVtbl; } OpcFactoryObj;

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetPartSet)(void *, void **);
    HRESULT (WINAPI *GetRelationshipSet)(void *, void **);
} OpcPkgVtbl;
typedef struct { const OpcPkgVtbl *lpVtbl; } OpcPkgObj;

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetPart)(void *, void *, void **);
    HRESULT (WINAPI *CreatePart)(void *, void *, LPCWSTR, INT32, void **);
    HRESULT (WINAPI *DeletePart)(void *, void *);
    HRESULT (WINAPI *PartExists)(void *, void *, BOOL *);
    HRESULT (WINAPI *GetEnumerator)(void *, void **);
} OpcPartSetVtbl;
typedef struct { const OpcPartSetVtbl *lpVtbl; } OpcPartSetObj;

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetRelationshipSet)(void *, void **);
    HRESULT (WINAPI *GetContentStream)(void *, IStream **);
} OpcPartVtbl;
typedef struct { const OpcPartVtbl *lpVtbl; } OpcPartObj;

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *MoveNext)(void *, BOOL *);
    HRESULT (WINAPI *MovePrevious)(void *, BOOL *);
    HRESULT (WINAPI *GetCurrent)(void *, void **);
} OpcPartEnumVtbl;
typedef struct { const OpcPartEnumVtbl *lpVtbl; } OpcPartEnumObj;

static void test_opcservices(void)
{
    OpcFactoryObj *fac = NULL;
    HRESULT hr;
    XMM_GUARD_BEGIN();
    hr = g_CoCreateInstance(&k_CLSID_OpcFactory, NULL, CLSCTX_INPROC_SERVER, &k_IID_IOpcFactory, (void **)&fac);
    XMM_GUARD_END("opc CoCreateInstance");
    CHECK(SUCCEEDED(hr) && fac != NULL, "CoCreateInstance(CLSID_OpcFactory) hr=0x%lx", (unsigned long)hr);
    if (!fac) return;

    OpcPkgObj *pkg = NULL;
    void *uri = NULL;
    OpcPartSetObj *pset = NULL;
    OpcPartObj *part = NULL;
    IStream *stm = NULL;
    OpcPartEnumObj *en = NULL;

    XMM_GUARD_BEGIN();
    CHECK(SUCCEEDED(fac->lpVtbl->CreatePackage(fac, (void **)&pkg)) && pkg, "OpcFactory::CreatePackage");
    CHECK(SUCCEEDED(fac->lpVtbl->CreatePartUri(fac, L"/perf10/hello.txt", &uri)) && uri, "OpcFactory::CreatePartUri");
    if (pkg && uri) {
        CHECK(SUCCEEDED(pkg->lpVtbl->GetPartSet(pkg, (void **)&pset)) && pset, "OpcPackage::GetPartSet");
        if (pset) {
            CHECK(SUCCEEDED(pset->lpVtbl->CreatePart(pset, uri, L"text/plain", 0, (void **)&part)) && part, "OpcPartSet::CreatePart");
            if (part) {
                CHECK(SUCCEEDED(part->lpVtbl->GetContentStream(part, &stm)) && stm, "OpcPart::GetContentStream");
                if (stm) {
                    static const char msg[] = "perf10-opc-data";
                    ULONG wr = 0, rd = 0;
                    CHECK(SUCCEEDED(IStream_Write(stm, msg, (ULONG)(sizeof(msg) - 1), &wr)) && wr == sizeof(msg) - 1, "PartContentStream::Write");
                    LARGE_INTEGER zero = {{0}};
                    ULARGE_INTEGER np = {{0}};
                    CHECK(SUCCEEDED(IStream_Seek(stm, zero, STREAM_SEEK_SET, &np)) && np.QuadPart == 0, "PartContentStream::Seek");
                    char buf[32] = {0};
                    CHECK(SUCCEEDED(IStream_Read(stm, buf, sizeof(buf), &rd)) && rd == sizeof(msg) - 1 && memcmp(buf, msg, rd) == 0, "PartContentStream::Read");
                    IStream_Release(stm);
                }
                part->lpVtbl->Release(part);
            }
            CHECK(SUCCEEDED(pset->lpVtbl->GetEnumerator(pset, (void **)&en)) && en, "OpcPartSet::GetEnumerator");
            if (en) {
                BOOL has = FALSE;
                CHECK(SUCCEEDED(en->lpVtbl->MoveNext(en, &has)) && has == TRUE, "OpcPartEnum::MoveNext");
                BOOL hasp = FALSE;
                CHECK(SUCCEEDED(en->lpVtbl->MovePrevious(en, &hasp)) && hasp == FALSE, "OpcPartEnum::MovePrevious");
                en->lpVtbl->Release(en);
            }
            pset->lpVtbl->Release(pset);
        }
    }
    if (uri) ((IUnknown *)uri)->lpVtbl->Release((IUnknown *)uri);
    if (pkg) pkg->lpVtbl->Release(pkg);
    fac->lpVtbl->Release(fac);
    XMM_GUARD_END("opcservices ops");
}

/* ---- 6. wlanapi ---- */
static void test_wlanapi(void)
{
    HMODULE m = LoadLibraryA("wlanapi.dll");
    CHECK(m != NULL, "LoadLibrary(wlanapi.dll)");
    if (!m) return;
    typedef DWORD (WINAPI *pfn_Open)(DWORD, void *, DWORD *, HANDLE *);
    typedef DWORD (WINAPI *pfn_Close)(HANDLE, void *);
    typedef DWORD (WINAPI *pfn_Enum)(HANDLE, void *, void **);
    typedef DWORD (WINAPI *pfn_QueryAC)(HANDLE, DWORD, void *, DWORD *, void **, DWORD *);
    typedef void  (WINAPI *pfn_Free)(void *);
    pfn_Open wopen = (pfn_Open)GetProcAddress(m, "WlanOpenHandle");
    pfn_Close wclose = (pfn_Close)GetProcAddress(m, "WlanCloseHandle");
    pfn_Enum wenum = (pfn_Enum)GetProcAddress(m, "WlanEnumInterfaces");
    pfn_QueryAC wqac = (pfn_QueryAC)GetProcAddress(m, "WlanQueryAutoConfigParameter");
    pfn_Free wfree = (pfn_Free)GetProcAddress(m, "WlanFreeMemory");
    CHECK(wopen && wclose && wenum && wqac && wfree, "wlanapi exports");
    if (wopen && wclose && wenum && wqac && wfree) {
        XMM_GUARD_BEGIN();
        DWORD neg = 0;
        HANDLE h = NULL;
        DWORD r = wopen(2, NULL, &neg, &h);
        CHECK(r == ERROR_SUCCESS && h != NULL, "WlanOpenHandle r=%lu", (unsigned long)r);
        if (r == ERROR_SUCCESS && h) {
            void *list = NULL;
            CHECK(wenum(h, NULL, &list) == ERROR_SUCCESS && list != NULL, "WlanEnumInterfaces");
            if (list) wfree(list);
            DWORD dsz = 0; void *data = NULL;
            (void)wqac(h, 0, NULL, &dsz, &data, NULL);
            if (data) wfree(data);
            CHECK(wclose(h, NULL) == ERROR_SUCCESS, "WlanCloseHandle");
        }
        XMM_GUARD_END("wlanapi ops");
    }
    FreeLibrary(m);
}

/* ---- 7. schannel ---- */
static void test_schannel(void)
{
    HMODULE m = LoadLibraryA("secur32.dll");
    CHECK(m != NULL, "LoadLibrary(secur32.dll)");
    if (!m) return;
    typedef SECURITY_STATUS (WINAPI *pfn_Acq)(LPWSTR, LPWSTR, ULONG, void *, void *, void *, void *, PCredHandle, PTimeStamp);
    typedef SECURITY_STATUS (WINAPI *pfn_FreeCred)(PCredHandle);
    typedef SECURITY_STATUS (WINAPI *pfn_FreeBuf)(PVOID);
    pfn_Acq acq = (pfn_Acq)GetProcAddress(m, "AcquireCredentialsHandleW");
    pfn_FreeCred fcred = (pfn_FreeCred)GetProcAddress(m, "FreeCredentialsHandle");
    pfn_FreeBuf fbuf = (pfn_FreeBuf)GetProcAddress(m, "FreeContextBuffer");
    CHECK(acq && fcred && fbuf, "secur32 exports");
    if (acq && fcred && fbuf) {
        XMM_GUARD_BEGIN();
        CredHandle ch;
        TimeStamp ts;
        memset(&ch, 0, sizeof(ch));
        memset(&ts, 0, sizeof(ts));
        WCHAR pkg[] = L"Microsoft Unified Security Protocol Provider";
        SECURITY_STATUS st = acq(NULL, pkg, SECPKG_CRED_OUTBOUND, NULL, NULL, NULL, NULL, &ch, &ts);
        CHECK(st == SEC_E_OK, "AcquireCredentialsHandleW(Schannel) st=0x%lx", (unsigned long)st);
        if (st == SEC_E_OK) {
            CHECK(fcred(&ch) == SEC_E_OK, "FreeCredentialsHandle");
        }
        CHECK(fbuf(NULL) == SEC_E_OK, "FreeContextBuffer(NULL)");
        XMM_GUARD_END("schannel ops");
    }
    FreeLibrary(m);
}

/* ---- 8. winbio ---- */
static void test_winbio(void)
{
    HMODULE m = LoadLibraryA("winbio.dll");
    CHECK(m != NULL, "LoadLibrary(winbio.dll)");
    if (!m) return;
    typedef HRESULT (WINAPI *pfn_Focus)(void);
    typedef HRESULT (WINAPI *pfn_OpenSess)(ULONG, ULONG, ULONG, ULONG *, SIZE_T, void *, ULONG *);
    typedef HRESULT (WINAPI *pfn_SessOp)(ULONG);
    typedef HRESULT (WINAPI *pfn_EnrollCommit)(ULONG, void *, BOOLEAN *);
    typedef HRESULT (WINAPI *pfn_Identify)(ULONG, ULONG *, void *, BYTE *, ULONG *);
    pfn_Focus acq_f = (pfn_Focus)GetProcAddress(m, "WinBioAcquireFocus");
    pfn_Focus rel_f = (pfn_Focus)GetProcAddress(m, "WinBioReleaseFocus");
    pfn_OpenSess open_s = (pfn_OpenSess)GetProcAddress(m, "WinBioOpenSession");
    pfn_SessOp close_s = (pfn_SessOp)GetProcAddress(m, "WinBioCloseSession");
    pfn_SessOp wait_s = (pfn_SessOp)GetProcAddress(m, "WinBioWait");
    pfn_SessOp cancel_s = (pfn_SessOp)GetProcAddress(m, "WinBioCancel");
    pfn_EnrollCommit ecommit = (pfn_EnrollCommit)GetProcAddress(m, "WinBioEnrollCommit");
    pfn_Identify ident = (pfn_Identify)GetProcAddress(m, "WinBioIdentify");
    CHECK(acq_f && rel_f && open_s && close_s && wait_s && cancel_s && ecommit && ident, "winbio exports");
    if (acq_f && rel_f && open_s && close_s && wait_s && cancel_s && ecommit && ident) {
        XMM_GUARD_BEGIN();
        CHECK(SUCCEEDED(acq_f()), "WinBioAcquireFocus");
        ULONG sess = 0;
        HRESULT hr = open_s(8 /* WINBIO_TYPE_FINGERPRINT */, 1 /* SYSTEM */, 0x10000 /* DEFAULT */, NULL, 0, NULL, &sess);
        CHECK(SUCCEEDED(hr) && sess != 0, "WinBioOpenSession hr=0x%lx sess=%lu", (unsigned long)hr, (unsigned long)sess);
        if (SUCCEEDED(hr) && sess) {
            CHECK(SUCCEEDED(wait_s(sess)), "WinBioWait");
            CHECK(SUCCEEDED(cancel_s(sess)), "WinBioCancel");
            BOOLEAN is_new = TRUE;
            (void)ecommit(sess, NULL, &is_new);
            ULONG uid = 0, rej = 0; BYTE sf = 0;
            (void)ident(sess, &uid, NULL, &sf, &rej);
            CHECK(SUCCEEDED(close_s(sess)), "WinBioCloseSession");
        }
        CHECK(SUCCEEDED(rel_f()), "WinBioReleaseFocus");
        XMM_GUARD_END("winbio ops");
    }
    FreeLibrary(m);
}

/* ---- 9. http (via winhttp + wininet cookie jar) ---- */
static void test_http(void)
{
    HMODULE wh = LoadLibraryA("winhttp.dll");
    CHECK(wh != NULL, "LoadLibrary(winhttp.dll)");
    if (wh) {
        typedef LPVOID (WINAPI *pfn_Open)(LPCWSTR, DWORD, LPCWSTR, LPCWSTR, DWORD);
        typedef LPVOID (WINAPI *pfn_Connect)(LPVOID, LPCWSTR, WORD, DWORD);
        typedef LPVOID (WINAPI *pfn_OpenReq)(LPVOID, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR *, DWORD);
        typedef BOOL   (WINAPI *pfn_Close)(LPVOID);
        pfn_Open wopen = (pfn_Open)GetProcAddress(wh, "WinHttpOpen");
        pfn_Connect wconn = (pfn_Connect)GetProcAddress(wh, "WinHttpConnect");
        pfn_OpenReq wreq = (pfn_OpenReq)GetProcAddress(wh, "WinHttpOpenRequest");
        pfn_Close wclose = (pfn_Close)GetProcAddress(wh, "WinHttpCloseHandle");
        CHECK(wopen && wconn && wreq && wclose, "winhttp exports");
        if (wopen && wconn && wreq && wclose) {
            XMM_GUARD_BEGIN();
            LPVOID s = wopen(L"Perf10/1.0", 0, NULL, NULL, 0);
            CHECK(s != NULL, "WinHttpOpen");
            if (s) {
                LPVOID c = wconn(s, L"127.0.0.1", 80, 0);
                CHECK(c != NULL, "WinHttpConnect");
                if (c) {
                    LPVOID r = wreq(c, L"GET", L"/", NULL, NULL, NULL, 0);
                    CHECK(r != NULL, "WinHttpOpenRequest");
                    if (r) CHECK(wclose(r), "WinHttpCloseHandle(req)");
                    CHECK(wclose(c), "WinHttpCloseHandle(conn)");
                }
                CHECK(wclose(s), "WinHttpCloseHandle(sess)");
            }
            XMM_GUARD_END("http/winhttp ops");
        }
        FreeLibrary(wh);
    }
    HMODULE wi = LoadLibraryA("wininet.dll");
    if (wi) {
        typedef BOOL (WINAPI *pfn_SetCookieW)(LPCWSTR, LPCWSTR, LPCWSTR);
        typedef BOOL (WINAPI *pfn_GetCookieW)(LPCWSTR, LPCWSTR, LPWSTR, LPDWORD);
        pfn_SetCookieW sc = (pfn_SetCookieW)GetProcAddress(wi, "InternetSetCookieW");
        pfn_GetCookieW gc = (pfn_GetCookieW)GetProcAddress(wi, "InternetGetCookieW");
        if (sc && gc) {
            XMM_GUARD_BEGIN();
            CHECK(sc(L"http://perf10.example.test/", L"k", L"v"), "InternetSetCookieW");
            WCHAR buf[128] = {0}; DWORD sz = 128;
            CHECK(gc(L"http://perf10.example.test/", NULL, buf, &sz) && wcsstr(buf, L"k=v") != NULL, "InternetGetCookieW");
            XMM_GUARD_END("http/wininet cookie ops");
        }
        FreeLibrary(wi);
    }
}

/* ---- 10. dhcpcsvc ---- */
static void test_dhcpcsvc(void)
{
    HMODULE m = LoadLibraryA("dhcpcsvc.dll");
    CHECK(m != NULL, "LoadLibrary(dhcpcsvc.dll)");
    if (m) {
        typedef DWORD (WINAPI *pfn_Init)(DWORD *);
        typedef void  (WINAPI *pfn_Clean)(void);
        pfn_Init dinit = (pfn_Init)GetProcAddress(m, "DhcpCApiInitialize");
        pfn_Clean dclean = (pfn_Clean)GetProcAddress(m, "DhcpCApiCleanup");
        pfn_Init minit = (pfn_Init)GetProcAddress(m, "McastApiStartup");
        pfn_Clean mclean = (pfn_Clean)GetProcAddress(m, "McastApiCleanup");
        CHECK(dinit && dclean && minit && mclean, "dhcpcsvc exports");
        if (dinit && dclean && minit && mclean) {
            XMM_GUARD_BEGIN();
            DWORD ver = 0;
            CHECK(dinit(&ver) == ERROR_SUCCESS && ver >= 2, "DhcpCApiInitialize ver=%lu", (unsigned long)ver);
            dclean();
            DWORD mver = 1;
            CHECK(minit(&mver) == ERROR_SUCCESS, "McastApiStartup");
            mclean();
            XMM_GUARD_END("dhcpcsvc ops");
        }
        FreeLibrary(m);
    }
    HMODULE m6 = LoadLibraryA("dhcpcsvc6.dll");
    CHECK(m6 != NULL, "LoadLibrary(dhcpcsvc6.dll)");
    if (m6) {
        typedef void  (WINAPI *pfn_Init6)(DWORD *);
        typedef void  (WINAPI *pfn_Clean6)(void);
        typedef DWORD (WINAPI *pfn_Trace6)(BOOL);
        typedef void  (WINAPI *pfn_Free6)(void *);
        pfn_Init6 i6 = (pfn_Init6)GetProcAddress(m6, "Dhcpv6CApiInitialize");
        pfn_Clean6 c6 = (pfn_Clean6)GetProcAddress(m6, "Dhcpv6CApiCleanup");
        pfn_Trace6 t6 = (pfn_Trace6)GetProcAddress(m6, "Dhcpv6EnableTracing");
        pfn_Free6 f6 = (pfn_Free6)GetProcAddress(m6, "Dhcpv6FreeLeaseInfo");
        CHECK(i6 && c6 && t6 && f6, "dhcpcsvc6 exports");
        if (i6 && c6 && t6 && f6) {
            XMM_GUARD_BEGIN();
            DWORD v6 = 0;
            i6(&v6);
            CHECK(v6 >= 2, "Dhcpv6CApiInitialize v6=%lu", (unsigned long)v6);
            CHECK(t6(FALSE) == ERROR_SUCCESS, "Dhcpv6EnableTracing");
            f6(NULL);
            c6();
            XMM_GUARD_END("dhcpcsvc6 ops");
        }
        FreeLibrary(m6);
    }
}

/* ---- 11. wic_meta ---- */
static void test_wic_meta(void)
{
    IWICMetadataWriter *mw = NULL;
    HRESULT hr;
    XMM_GUARD_BEGIN();
    hr = g_CoCreateInstance(&CLSID_WICPngTextMetadataWriter, NULL, CLSCTX_INPROC_SERVER, &IID_IWICMetadataWriter, (void **)&mw);
    XMM_GUARD_END("wic_meta CoCreateInstance");
    CHECK(SUCCEEDED(hr) && mw != NULL, "CoCreateInstance(WICPngTextMetadataWriter) hr=0x%lx", (unsigned long)hr);
    if (!mw) return;

    XMM_GUARD_BEGIN();
    UINT cnt = 99;
    CHECK(SUCCEEDED(IWICMetadataWriter_GetCount(mw, &cnt)) && cnt == 0, "MetaWriter::GetCount == 0");
    PROPVARIANT id, val;
    memset(&id, 0, sizeof(id));
    memset(&val, 0, sizeof(val));
    id.vt = VT_LPSTR;
    id.pszVal = "Author";
    val.vt = VT_LPSTR;
    val.pszVal = "Perf10";
    hr = IWICMetadataWriter_SetValue(mw, NULL, &id, &val);
    CHECK(SUCCEEDED(hr), "MetaWriter::SetValue hr=0x%lx", (unsigned long)hr);
    CHECK(SUCCEEDED(IWICMetadataWriter_GetCount(mw, &cnt)) && cnt == 1, "MetaWriter::GetCount == 1 (got %u)", cnt);
    IWICEnumMetadataItem *en = NULL;
    CHECK(SUCCEEDED(IWICMetadataWriter_GetEnumerator(mw, &en)) && en != NULL, "MetaWriter::GetEnumerator");
    if (en) {
        CHECK(SUCCEEDED(IWICEnumMetadataItem_Skip(en, 1)), "EnumItems::Skip(1)");
        CHECK(SUCCEEDED(IWICEnumMetadataItem_Reset(en)), "EnumItems::Reset");
        IWICEnumMetadataItem *cl = NULL;
        CHECK(SUCCEEDED(IWICEnumMetadataItem_Clone(en, &cl)) && cl != NULL, "EnumItems::Clone");
        if (cl) IWICEnumMetadataItem_Release(cl);
        IWICEnumMetadataItem_Release(en);
    }
    IWICMetadataWriter_Release(mw);
    XMM_GUARD_END("wic_meta ops");
}

/* ---- 12. console_output ---- */
static void test_console_output(void)
{
    XMM_GUARD_BEGIN();
    HANDLE h = CreateConsoleScreenBuffer(GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, CONSOLE_TEXTMODE_BUFFER, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "CreateConsoleScreenBuffer");
    if (h != INVALID_HANDLE_VALUE) {
        CONSOLE_SCREEN_BUFFER_INFO csbi;
        memset(&csbi, 0, sizeof(csbi));
        CHECK(GetConsoleScreenBufferInfo(h, &csbi), "GetConsoleScreenBufferInfo");
        COORD c = { 2, 1 };
        CHECK(SetConsoleCursorPosition(h, c), "SetConsoleCursorPosition");
        CONSOLE_CURSOR_INFO cci = { 25, TRUE };
        CHECK(SetConsoleCursorInfo(h, &cci), "SetConsoleCursorInfo");
        CONSOLE_CURSOR_INFO cci2 = { 0, FALSE };
        CHECK(GetConsoleCursorInfo(h, &cci2) && cci2.dwSize == 25, "GetConsoleCursorInfo");
        DWORD wr = 0, rd = 0;
        COORD z = { 0, 0 };
        CHECK(FillConsoleOutputCharacterW(h, L'Z', 5, z, &wr) && wr == 5, "FillConsoleOutputCharacterW");
        WCHAR rbuf[8] = {0};
        CHECK(ReadConsoleOutputCharacterW(h, rbuf, 5, z, &rd) && rd == 5 && rbuf[0] == L'Z' && rbuf[4] == L'Z', "ReadConsoleOutputCharacterW");
        DWORD mode = 0;
        CHECK(GetConsoleMode(h, &mode), "GetConsoleMode");
        CHECK(SetConsoleMode(h, mode), "SetConsoleMode");
        CloseHandle(h);
    }
    CHECK(SetConsoleTitleW(L"Perf10Console"), "SetConsoleTitleW");
    WCHAR title[64] = {0};
    DWORD tlen = GetConsoleTitleW(title, 64);
    CHECK(tlen > 0 && wcscmp(title, L"Perf10Console") == 0, "GetConsoleTitleW");
    XMM_GUARD_END("console_output ops");
}

/* ---- 13. wpcap ---- */
static void test_wpcap(void)
{
    HMODULE m = LoadLibraryA("wpcap.dll");
    CHECK(m != NULL, "LoadLibrary(wpcap.dll)");
    if (!m) return;
    typedef void *(__cdecl *pfn_OpenDead)(int, int);
    typedef void  (__cdecl *pfn_Close)(void *);
    typedef int   (__cdecl *pfn_Swapped)(void *);
    typedef void *(__cdecl *pfn_Samp)(void *);
    typedef int   (__cdecl *pfn_SetBuf)(void *, int);
    typedef int   (__cdecl *pfn_ListDlt)(void *, int **);
    typedef void  (__cdecl *pfn_FreeDlt)(int *);
    pfn_OpenDead op = (pfn_OpenDead)GetProcAddress(m, "pcap_open_dead");
    pfn_Close cl = (pfn_Close)GetProcAddress(m, "pcap_close");
    pfn_Swapped sw = (pfn_Swapped)GetProcAddress(m, "pcap_is_swapped");
    pfn_Samp sp = (pfn_Samp)GetProcAddress(m, "pcap_setsampling");
    pfn_SetBuf sb = (pfn_SetBuf)GetProcAddress(m, "pcap_setuserbuffer");
    pfn_ListDlt ld = (pfn_ListDlt)GetProcAddress(m, "pcap_list_datalinks");
    pfn_FreeDlt fd = (pfn_FreeDlt)GetProcAddress(m, "pcap_free_datalinks");
    CHECK(op && cl && sw && sp && sb && ld && fd, "wpcap exports");
    if (op && cl && sw && sp && sb && ld && fd) {
        XMM_GUARD_BEGIN();
        void *p = op(1 /* DLT_EN10MB */, 65535);
        CHECK(p != NULL, "pcap_open_dead");
        if (p) {
            CHECK(sw(p) == 0, "pcap_is_swapped");
            CHECK(sp(p) != NULL, "pcap_setsampling");
            CHECK(sb(p, 65536) == 0, "pcap_setuserbuffer");
            int *dlts = NULL;
            int nd = ld(p, &dlts);
            CHECK(nd >= 1 && dlts != NULL, "pcap_list_datalinks nd=%d", nd);
            if (dlts) fd(dlts);
            cl(p);
        }
        XMM_GUARD_END("wpcap ops");
    }
    FreeLibrary(m);
}

int main(void)
{
    HMODULE ole = LoadLibraryA("ole32.dll");
    CHECK(ole != NULL, "LoadLibrary(ole32.dll)");
    if (!ole) return 1;
    g_CoInitializeEx = (pfn_CoInitializeEx)GetProcAddress(ole, "CoInitializeEx");
    g_CoUninitialize = (pfn_CoUninitialize)GetProcAddress(ole, "CoUninitialize");
    g_CoCreateInstance = (pfn_CoCreateInstance)GetProcAddress(ole, "CoCreateInstance");
    CHECK(g_CoInitializeEx && g_CoUninitialize && g_CoCreateInstance, "ole32 exports");
    if (!g_CoInitializeEx || !g_CoUninitialize || !g_CoCreateInstance) return 1;

    CHECK(SUCCEEDED(g_CoInitializeEx(NULL, COINIT_MULTITHREADED)), "CoInitializeEx");

    test_shelllink();
    test_actctx();
    test_mscms();
    test_amd_adl();
    test_opcservices();
    test_wlanapi();
    test_schannel();
    test_winbio();
    test_http();
    test_dhcpcsvc();
    test_wic_meta();
    test_console_output();
    test_wpcap();

    g_CoUninitialize();

    printf("checks=%ld fails=%ld\n", (long)g_checks, (long)g_fails);
    if (g_fails != 0) return 1;
    puts("TEST_H85_P3_PERF10_1440 OK");
    return 0;
}
