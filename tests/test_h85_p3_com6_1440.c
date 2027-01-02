/*
 * Focused dual-arch regression test for Bug Hunt 85 P3 COM6 (H84-AV-12 Part 6):
 * Fault-safe COM/BSTR/HSTRING/VARIANT/scalar out-parameter clears & publishes
 * + safe SysvScopedLock sweep across src/windows_storage.cpp and src/msxml.cpp.
 *
 * Covers:
 *  1. Windows.Storage.* (windows.storage.dll exports + WinRT factories & objects):
 *     - StorageFolder / StorageFile / IStorageItem / IBasicProperties /
 *       InMemoryRandomAccessStream / RandomAccessStreamReference /
 *       StorageItemAccessList / ApplicationData (if activatable)
 *     - NULL, PAGE_READONLY, PAGE_NOACCESS out-params
 *     - Refcount zero-leak verification & HSTRING rollback / round-trip
 *     - XMM6-15 preservation on x64
 *  2. MSXML (IXMLDOMDocument2, IXMLDOMNode, IXMLDOMElement, IXMLDOMNamedNodeMap,
 *     IXMLDOMNodeList, IXMLDOMParseError, IXMLDOMSchemaCollection2, IXSLTemplate):
 *     - NULL (exact E_INVALIDARG / E_POINTER parity), PAGE_READONLY, PAGE_NOACCESS
 *     - Win11 invalid-argument *out preservation (createElement L"", getQualifiedItem NULL)
 *     - Refcount & BSTR/VARIANT zero-leak verification on fault
 *     - XMM6-15 preservation on x64
 */
#define COBJMACROS
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <objbase.h>
#include <initguid.h>
#include <msxml6.h>
#include <shlobj.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0;
static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        g_fails++; \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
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
#define XMM_GUARD_BEGIN() do { xmm128_t _xmm_s[10]; load_xmm_canary(_xmm_s)
#define XMM_GUARD_END(tag) CHECK(check_and_restore_xmm(_xmm_s), "XMM6-15 clobbered in %s", tag); } while (0)
#else
#define XMM_GUARD_BEGIN() do {
#define XMM_GUARD_END(tag) } while (0)
#endif

static void *g_ro_page = NULL;
static void *g_na_page = NULL;

static ULONG peek_refcount(IUnknown *u)
{
    u->lpVtbl->AddRef(u);
    return u->lpVtbl->Release(u);
}

static void check_qi_fault_safe(const char *tag, IUnknown *u, const IID *iid)
{
    ULONG base = peek_refcount(u);
    void *rw = (void *)(uintptr_t)0xDEADBEEFu;
    HRESULT hr;

    XMM_GUARD_BEGIN();
    hr = u->lpVtbl->QueryInterface(u, iid, NULL);
    XMM_GUARD_END(tag);
    CHECK(hr == E_POINTER, "%s QI(NULL) hr=0x%08lx", tag, (unsigned long)hr);
    CHECK(peek_refcount(u) == base, "%s QI(NULL) ref leak %lu != %lu", tag, (unsigned long)peek_refcount(u), (unsigned long)base);

    XMM_GUARD_BEGIN();
    hr = u->lpVtbl->QueryInterface(u, iid, (void **)g_ro_page);
    XMM_GUARD_END(tag);
    CHECK(hr == E_POINTER, "%s QI(RO) hr=0x%08lx", tag, (unsigned long)hr);
    CHECK(peek_refcount(u) == base, "%s QI(RO) ref leak %lu != %lu", tag, (unsigned long)peek_refcount(u), (unsigned long)base);

    XMM_GUARD_BEGIN();
    hr = u->lpVtbl->QueryInterface(u, iid, (void **)g_na_page);
    XMM_GUARD_END(tag);
    CHECK(hr == E_POINTER, "%s QI(NA) hr=0x%08lx", tag, (unsigned long)hr);
    CHECK(peek_refcount(u) == base, "%s QI(NA) ref leak %lu != %lu", tag, (unsigned long)peek_refcount(u), (unsigned long)base);

    XMM_GUARD_BEGIN();
    hr = u->lpVtbl->QueryInterface(u, iid, &rw);
    XMM_GUARD_END(tag);
    CHECK(hr == S_OK && rw != NULL, "%s QI(RW) hr=0x%08lx ptr=%p", tag, (unsigned long)hr, rw);
    if (SUCCEEDED(hr) && rw) {
        IUnknown *p = (IUnknown *)rw;
        p->lpVtbl->Release(p);
    }
    CHECK(peek_refcount(u) == base, "%s QI(RW)+Release ref %lu != %lu", tag, (unsigned long)peek_refcount(u), (unsigned long)base);
}

/* ---- 1. Windows.Storage.* ---- */
typedef void *HSTRING_t;
typedef HRESULT (WINAPI *fn_WindowsCreateString)(const WCHAR *, UINT32, HSTRING_t *);
typedef HRESULT (WINAPI *fn_WindowsDeleteString)(HSTRING_t);
typedef const WCHAR *(WINAPI *fn_WindowsGetStringRawBuffer)(HSTRING_t, UINT32 *);
typedef HRESULT (WINAPI *fn_RoGetActivationFactory)(HSTRING_t, REFIID, void **);
typedef HRESULT (WINAPI *fn_DllGetActivationFactory)(HSTRING_t, void **);
typedef HRESULT (WINAPI *fn_SHKnownFolderFromCSIDL)(int, GUID *);
typedef HRESULT (WINAPI *fn_SHKnownFolderToCSIDL)(const GUID *, int *);
typedef HRESULT (WINAPI *fn_GetFindDataForPath)(const WCHAR *, void *);
typedef HRESULT (WINAPI *fn_GetSystemPersistedStorageItemList)(const GUID *, void **);
typedef HRESULT (WINAPI *fn_CreateInstance)(IUnknown *, const GUID *, void **);

static const GUID IID_IInspectable_t              = { 0xaf86e2e0, 0xb12d, 0x4c6a, { 0x9c,0x5a, 0xd7,0xaa,0x65,0x10,0x1e,0x90 } };
static const GUID IID_IActivationFactory_t        = { 0x00000035, 0x0000, 0x0000, { 0xc0,0x00, 0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID IID_IRandomAccessStream_t       = { 0x905a0fe1, 0xbc53, 0x11df, { 0x8c,0x49, 0x00,0x1e,0x4f,0xc6,0x86,0xda } };
static const GUID IID_IStorageItem_t              = { 0x4207a996, 0xca2f, 0x42f7, { 0xbd,0xe8, 0x8b,0x10,0x45,0x7a,0x7f,0x30 } };
static const GUID IID_IStorageFile_t              = { 0xfa3f6186, 0x4214, 0x428c, { 0xa6,0x4c, 0x14,0xc9,0xac,0x73,0x15,0xea } };
static const GUID IID_IStorageFolder_t            = { 0x72d1cb78, 0xb3ef, 0x4f75, { 0xa8,0x0b, 0x6f,0xd9,0xda,0xe2,0x94,0x4b } };
static const GUID IID_IStorageFileStatics_t       = { 0x5984c710, 0xdaf2, 0x43c8, { 0x8b,0xb4, 0xa4,0xd3,0xea,0xcf,0xd0,0x3f } };
static const GUID IID_IStorageFolderStatics_t     = { 0x08f327ff, 0x85d5, 0x48b9, { 0xae,0xe9, 0x28,0x51,0x1e,0x33,0x9f,0x9f } };
static const GUID IID_IStorageItemAccessList_t    = { 0x2caff6ad, 0xde90, 0x47f5, { 0xb2,0xc3, 0xdd,0x36,0xc9,0xfd,0xd4,0x53 } };
static const GUID IID_IApplicationDataStatics_t   = { 0x5612147b, 0xe843, 0x45e3, { 0x94,0xd8, 0x06,0x16,0x9e,0x3c,0x8e,0x17 } };

static fn_WindowsCreateString pWinCreateStr;
static fn_WindowsDeleteString pWinDeleteStr;
static fn_WindowsGetStringRawBuffer pWinGetRawBuf;

static HSTRING_t make_hs(const WCHAR *s)
{
    HSTRING_t h = NULL;
    if (pWinCreateStr && s)
        pWinCreateStr(s, (UINT32)wcslen(s), &h);
    return h;
}

static void check_inspectable_fault_safe(const char *tag, void *insp)
{
    void **vt = *(void ***)insp;
    typedef HRESULT (WINAPI *fn_GetClassName)(void *, HSTRING_t *);
    typedef HRESULT (WINAPI *fn_GetTrustLevel)(void *, int *);
    fn_GetClassName get_cls = (fn_GetClassName)vt[4];
    fn_GetTrustLevel get_tl = (fn_GetTrustLevel)vt[5];
    HSTRING_t hs = NULL;
    int tl = -1;
    HRESULT hr;

    check_qi_fault_safe(tag, (IUnknown *)insp, &IID_IInspectable_t);

    XMM_GUARD_BEGIN();
    hr = get_cls(insp, NULL);
    XMM_GUARD_END(tag);
    CHECK(hr == E_POINTER, "%s GetRuntimeClassName(NULL) hr=0x%08lx", tag, (unsigned long)hr);

    XMM_GUARD_BEGIN();
    hr = get_cls(insp, (HSTRING_t *)g_ro_page);
    XMM_GUARD_END(tag);
    CHECK(hr == E_POINTER, "%s GetRuntimeClassName(RO) hr=0x%08lx", tag, (unsigned long)hr);

    XMM_GUARD_BEGIN();
    hr = get_cls(insp, (HSTRING_t *)g_na_page);
    XMM_GUARD_END(tag);
    CHECK(hr == E_POINTER, "%s GetRuntimeClassName(NA) hr=0x%08lx", tag, (unsigned long)hr);

    XMM_GUARD_BEGIN();
    hr = get_cls(insp, &hs);
    XMM_GUARD_END(tag);
    CHECK(hr == S_OK && hs != NULL, "%s GetRuntimeClassName(RW) hr=0x%08lx", tag, (unsigned long)hr);
    if (hs) pWinDeleteStr(hs);

    XMM_GUARD_BEGIN();
    CHECK(get_tl(insp, NULL) == E_POINTER, "%s GetTrustLevel(NULL)", tag);
    CHECK(get_tl(insp, (int *)g_ro_page) == E_POINTER, "%s GetTrustLevel(RO)", tag);
    CHECK(get_tl(insp, (int *)g_na_page) == E_POINTER, "%s GetTrustLevel(NA)", tag);
    CHECK(get_tl(insp, &tl) == S_OK && tl == 0, "%s GetTrustLevel(RW)", tag);
    XMM_GUARD_END(tag);
}

static void test_windows_storage(void)
{
    HMODULE hCombase = LoadLibraryW(L"combase.dll");
    HMODULE hWs = LoadLibraryW(L"windows.storage.dll");
    CHECK(hCombase != NULL && hWs != NULL, "LoadLibrary combase/windows.storage");
    if (!hCombase || !hWs) return;

    pWinCreateStr = (fn_WindowsCreateString)(void *)GetProcAddress(hCombase, "WindowsCreateString");
    pWinDeleteStr = (fn_WindowsDeleteString)(void *)GetProcAddress(hCombase, "WindowsDeleteString");
    pWinGetRawBuf = (fn_WindowsGetStringRawBuffer)(void *)GetProcAddress(hCombase, "WindowsGetStringRawBuffer");
    fn_RoGetActivationFactory pRoGetAF = (fn_RoGetActivationFactory)(void *)GetProcAddress(hCombase, "RoGetActivationFactory");
    fn_DllGetActivationFactory pWsGetAF = (fn_DllGetActivationFactory)(void *)GetProcAddress(hWs, "DllGetActivationFactory");
    CHECK(pWinCreateStr && pWinDeleteStr && pWinGetRawBuf && pWsGetAF, "resolve WinRT/windows.storage exports");
    if (!pWinCreateStr || !pWinDeleteStr || !pWinGetRawBuf || !pWsGetAF) return;

    /* 1a. DllGetActivationFactory fault safety */
    HSTRING_t cls_ras = make_hs(L"Windows.Storage.Streams.InMemoryRandomAccessStream");
    XMM_GUARD_BEGIN();
    CHECK(pWsGetAF(cls_ras, NULL) == E_POINTER, "ws DllGetActivationFactory(NULL)");
    CHECK(pWsGetAF(cls_ras, (void **)g_ro_page) == E_POINTER, "ws DllGetActivationFactory(RO)");
    CHECK(pWsGetAF(cls_ras, (void **)g_na_page) == E_POINTER, "ws DllGetActivationFactory(NA)");
    XMM_GUARD_END("ws DllGetActivationFactory");

    /* 1b. InMemoryRandomAccessStream factory + instance */
    void *ras_af = NULL;
    HRESULT hr = pWsGetAF(cls_ras, &ras_af);
    CHECK(hr == S_OK && ras_af != NULL, "ws InMemoryRandomAccessStream AF hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && ras_af) {
        check_qi_fault_safe("InMemRasAF", (IUnknown *)ras_af, &IID_IActivationFactory_t);
        void **af_vt = *(void ***)ras_af;
        typedef HRESULT (WINAPI *fn_Activate)(void *, void **);
        fn_Activate activate = (fn_Activate)af_vt[6];
        CHECK(activate(ras_af, NULL) == E_POINTER, "InMemRasAF ActivateInstance(NULL)");
        CHECK(activate(ras_af, (void **)g_ro_page) == E_POINTER, "InMemRasAF ActivateInstance(RO)");
        CHECK(activate(ras_af, (void **)g_na_page) == E_POINTER, "InMemRasAF ActivateInstance(NA)");

        void *ras = NULL;
        hr = activate(ras_af, &ras);
        CHECK(hr == S_OK && ras != NULL, "InMemRas ActivateInstance(RW) hr=0x%08lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && ras) {
            check_inspectable_fault_safe("InMemRas", ras);
            void **rvt = *(void ***)ras;
            typedef HRESULT (WINAPI *fn_get_u64)(void *, uint64_t *);
            typedef HRESULT (WINAPI *fn_get_bool)(void *, uint8_t *);
            fn_get_u64 get_size = (fn_get_u64)rvt[6];
            fn_get_u64 get_pos = (fn_get_u64)rvt[10];
            fn_get_bool get_can_read = (fn_get_bool)rvt[13];
            uint64_t u64 = 99;
            uint8_t b = 99;
            XMM_GUARD_BEGIN();
            CHECK(get_size(ras, NULL) == E_POINTER, "InMemRas get_Size(NULL)");
            CHECK(get_size(ras, (uint64_t *)g_ro_page) == E_POINTER, "InMemRas get_Size(RO)");
            CHECK(get_size(ras, (uint64_t *)g_na_page) == E_POINTER, "InMemRas get_Size(NA)");
            CHECK(get_size(ras, &u64) == S_OK && u64 == 0, "InMemRas get_Size(RW)");
            CHECK(get_pos(ras, (uint64_t *)g_ro_page) == E_POINTER, "InMemRas get_Position(RO)");
            CHECK(get_can_read(ras, NULL) == E_POINTER, "InMemRas get_CanRead(NULL)");
            CHECK(get_can_read(ras, (uint8_t *)g_ro_page) == E_POINTER, "InMemRas get_CanRead(RO)");
            CHECK(get_can_read(ras, (uint8_t *)g_na_page) == E_POINTER, "InMemRas get_CanRead(NA)");
            CHECK(get_can_read(ras, &b) == S_OK && b == 1, "InMemRas get_CanRead(RW)");
            XMM_GUARD_END("InMemRas getters");
            ((IUnknown *)ras)->lpVtbl->Release((IUnknown *)ras);
        }
        ((IUnknown *)ras_af)->lpVtbl->Release((IUnknown *)ras_af);
    }
    pWinDeleteStr(cls_ras);

    /* 1c. StorageFolder + StorageFile + IStorageItem fault safety & zero ref/HSTRING leaks */
    WCHAR tmp_dir[MAX_PATH], tmp_file[MAX_PATH];
    DWORD tlen = GetTempPathW(MAX_PATH, tmp_dir);
    CHECK(tlen > 0 && tlen < MAX_PATH - 32, "GetTempPathW");
    if (tlen > 0 && tmp_dir[tlen - 1] == L'\\' && tlen > 3) tmp_dir[tlen - 1] = 0;
    swprintf(tmp_file, MAX_PATH, L"%ls\\h85_com6_%lu.tmp", tmp_dir, (unsigned long)GetCurrentProcessId());
    HANDLE hf = CreateFileW(tmp_file, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW temp file");
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(hf, "hello", 5, &wr, NULL);
        CloseHandle(hf);
    }

    HSTRING_t cls_folder = make_hs(L"Windows.Storage.StorageFolder");
    void *folder_af = NULL;
    hr = pWsGetAF(cls_folder, &folder_af);
    CHECK(hr == S_OK && folder_af != NULL, "StorageFolder AF hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && folder_af) {
        check_qi_fault_safe("StorageFolderAF", (IUnknown *)folder_af, &IID_IStorageFolderStatics_t);
        void *fstat = NULL;
        hr = ((IUnknown *)folder_af)->lpVtbl->QueryInterface((IUnknown *)folder_af, &IID_IStorageFolderStatics_t, &fstat);
        CHECK(hr == S_OK && fstat != NULL, "QI IStorageFolderStatics hr=0x%08lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && fstat) {
            typedef HRESULT (WINAPI *fn_GetFromPathAsync)(void *, HSTRING_t, void **);
            fn_GetFromPathAsync get_folder_async = (fn_GetFromPathAsync)(*(void ***)fstat)[6];
            HSTRING_t hs_dir = make_hs(tmp_dir);
            CHECK(get_folder_async(fstat, hs_dir, NULL) == E_POINTER, "GetFolderFromPathAsync(NULL)");
            CHECK(get_folder_async(fstat, hs_dir, (void **)g_ro_page) == E_POINTER, "GetFolderFromPathAsync(RO)");
            CHECK(get_folder_async(fstat, hs_dir, (void **)g_na_page) == E_POINTER, "GetFolderFromPathAsync(NA)");

            void *op = NULL;
            hr = get_folder_async(fstat, hs_dir, &op);
            CHECK(hr == S_OK && op != NULL, "GetFolderFromPathAsync(RW) hr=0x%08lx", (unsigned long)hr);
            if (SUCCEEDED(hr) && op) {
                check_inspectable_fault_safe("GetFolderOp", op);
                typedef HRESULT (WINAPI *fn_GetResults)(void *, void **);
                fn_GetResults get_res = (fn_GetResults)(*(void ***)op)[8];
                ULONG op_base = peek_refcount((IUnknown *)op);
                CHECK(get_res(op, NULL) == E_POINTER, "GetFolderOp GetResults(NULL)");
                CHECK(get_res(op, (void **)g_ro_page) == E_POINTER, "GetFolderOp GetResults(RO)");
                CHECK(get_res(op, (void **)g_na_page) == E_POINTER, "GetFolderOp GetResults(NA)");
                CHECK(peek_refcount((IUnknown *)op) == op_base, "GetFolderOp ref leak");

                void *folder = NULL;
                hr = get_res(op, &folder);
                CHECK(hr == S_OK && folder != NULL, "GetFolderOp GetResults(RW) hr=0x%08lx", (unsigned long)hr);
                if (SUCCEEDED(hr) && folder) {
                    check_inspectable_fault_safe("StorageFolder", folder);
                    check_qi_fault_safe("StorageFolder->IStorageItem", (IUnknown *)folder, &IID_IStorageItem_t);
                    /* Test IStorageFolder::GetFilesAsync(RO/NA) */
                    typedef HRESULT (WINAPI *fn_GetItems)(void *, void **);
                    fn_GetItems get_files = (fn_GetItems)(*(void ***)folder)[13];
                    CHECK(get_files(folder, NULL) == E_POINTER, "StorageFolder GetFilesAsync(NULL)");
                    CHECK(get_files(folder, (void **)g_ro_page) == E_POINTER, "StorageFolder GetFilesAsync(RO)");
                    CHECK(get_files(folder, (void **)g_na_page) == E_POINTER, "StorageFolder GetFilesAsync(NA)");
                    ((IUnknown *)folder)->lpVtbl->Release((IUnknown *)folder);
                }
                ((IUnknown *)op)->lpVtbl->Release((IUnknown *)op);
            }
            pWinDeleteStr(hs_dir);
            ((IUnknown *)fstat)->lpVtbl->Release((IUnknown *)fstat);
        }
        ((IUnknown *)folder_af)->lpVtbl->Release((IUnknown *)folder_af);
    }
    pWinDeleteStr(cls_folder);

    HSTRING_t cls_file = make_hs(L"Windows.Storage.StorageFile");
    void *file_af = NULL;
    hr = pWsGetAF(cls_file, &file_af);
    CHECK(hr == S_OK && file_af != NULL, "StorageFile AF hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && file_af) {
        void *fstat = NULL;
        hr = ((IUnknown *)file_af)->lpVtbl->QueryInterface((IUnknown *)file_af, &IID_IStorageFileStatics_t, &fstat);
        CHECK(hr == S_OK && fstat != NULL, "QI IStorageFileStatics hr=0x%08lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && fstat) {
            typedef HRESULT (WINAPI *fn_GetFromPathAsync)(void *, HSTRING_t, void **);
            fn_GetFromPathAsync get_file_async = (fn_GetFromPathAsync)(*(void ***)fstat)[6];
            HSTRING_t hs_file = make_hs(tmp_file);
            void *op = NULL;
            hr = get_file_async(fstat, hs_file, &op);
            CHECK(hr == S_OK && op != NULL, "GetFileFromPathAsync(RW) hr=0x%08lx", (unsigned long)hr);
            if (SUCCEEDED(hr) && op) {
                typedef HRESULT (WINAPI *fn_GetResults)(void *, void **);
                void *sfile = NULL;
                hr = ((fn_GetResults)(*(void ***)op)[8])(op, &sfile);
                CHECK(hr == S_OK && sfile != NULL, "StorageFile GetResults hr=0x%08lx", (unsigned long)hr);
                if (SUCCEEDED(hr) && sfile) {
                    check_inspectable_fault_safe("StorageFile", sfile);
                    typedef HRESULT (WINAPI *fn_GetHs)(void *, HSTRING_t *);
                    fn_GetHs get_ft = (fn_GetHs)(*(void ***)sfile)[6];
                    fn_GetHs get_ct = (fn_GetHs)(*(void ***)sfile)[7];
                    HSTRING_t ft = NULL, ct = NULL;
                    CHECK(get_ft(sfile, NULL) == E_POINTER, "StorageFile get_FileType(NULL)");
                    CHECK(get_ft(sfile, (HSTRING_t *)g_ro_page) == E_POINTER, "StorageFile get_FileType(RO)");
                    CHECK(get_ft(sfile, (HSTRING_t *)g_na_page) == E_POINTER, "StorageFile get_FileType(NA)");
                    CHECK(get_ft(sfile, &ft) == S_OK && ft != NULL, "StorageFile get_FileType(RW)");
                    if (ft) pWinDeleteStr(ft);
                    CHECK(get_ct(sfile, (HSTRING_t *)g_ro_page) == E_POINTER, "StorageFile get_ContentType(RO)");
                    CHECK(get_ct(sfile, &ct) == S_OK && ct != NULL, "StorageFile get_ContentType(RW)");
                    if (ct) pWinDeleteStr(ct);

                    /* IStorageItem methods: get_Name, get_Path, get_Attributes, get_DateCreated, IsOfType */
                    void *sitem = NULL;
                    hr = ((IUnknown *)sfile)->lpVtbl->QueryInterface((IUnknown *)sfile, &IID_IStorageItem_t, &sitem);
                    CHECK(hr == S_OK && sitem != NULL, "StorageFile QI IStorageItem hr=0x%08lx", (unsigned long)hr);
                    if (SUCCEEDED(hr) && sitem) {
                        void **ivt = *(void ***)sitem;
                        fn_GetHs get_name = (fn_GetHs)ivt[11];
                        fn_GetHs get_path = (fn_GetHs)ivt[12];
                        typedef HRESULT (WINAPI *fn_GetDword)(void *, DWORD *);
                        typedef HRESULT (WINAPI *fn_GetI64)(void *, int64_t *);
                        typedef HRESULT (WINAPI *fn_IsOfType)(void *, int, uint8_t *);
                        fn_GetDword get_attr = (fn_GetDword)ivt[13];
                        fn_GetI64 get_date = (fn_GetI64)ivt[14];
                        fn_IsOfType is_of_type = (fn_IsOfType)ivt[15];
                        HSTRING_t hn = NULL, hp = NULL;
                        DWORD attrs = 0;
                        int64_t dt = 0;
                        uint8_t isf = 99;
                        XMM_GUARD_BEGIN();
                        CHECK(get_name(sitem, (HSTRING_t *)g_ro_page) == E_POINTER, "IStorageItem get_Name(RO)");
                        CHECK(get_name(sitem, (HSTRING_t *)g_na_page) == E_POINTER, "IStorageItem get_Name(NA)");
                        CHECK(get_name(sitem, &hn) == S_OK && hn != NULL, "IStorageItem get_Name(RW)");
                        CHECK(get_path(sitem, (HSTRING_t *)g_ro_page) == E_POINTER, "IStorageItem get_Path(RO)");
                        CHECK(get_path(sitem, &hp) == S_OK && hp != NULL, "IStorageItem get_Path(RW)");
                        CHECK(get_attr(sitem, NULL) == E_POINTER, "IStorageItem get_Attributes(NULL)");
                        CHECK(get_attr(sitem, (DWORD *)g_ro_page) == E_POINTER, "IStorageItem get_Attributes(RO)");
                        CHECK(get_attr(sitem, &attrs) == S_OK, "IStorageItem get_Attributes(RW)");
                        CHECK(get_date(sitem, (int64_t *)g_ro_page) == E_POINTER, "IStorageItem get_DateCreated(RO)");
                        CHECK(get_date(sitem, &dt) == S_OK, "IStorageItem get_DateCreated(RW)");
                        CHECK(is_of_type(sitem, 1, (uint8_t *)g_ro_page) == E_POINTER, "IStorageItem IsOfType(RO)");
                        CHECK(is_of_type(sitem, 1, &isf) == S_OK && isf == 1, "IStorageItem IsOfType(RW)");
                        XMM_GUARD_END("IStorageItem getters");
                        if (hn) pWinDeleteStr(hn);
                        if (hp) pWinDeleteStr(hp);

                        /* StorageItemAccessList via GetSystemPersistedStorageItemList */
                        fn_GetSystemPersistedStorageItemList pGetList =
                            (fn_GetSystemPersistedStorageItemList)(void *)GetProcAddress(hWs, "GetSystemPersistedStorageItemList");
                        CHECK(pGetList != NULL, "GetSystemPersistedStorageItemList export");
                        if (pGetList) {
                            XMM_GUARD_BEGIN();
                            CHECK(pGetList(&IID_IStorageItemAccessList_t, NULL) == E_POINTER, "GetSysList(NULL)");
                            CHECK(pGetList(&IID_IStorageItemAccessList_t, (void **)g_ro_page) == E_POINTER, "GetSysList(RO)");
                            CHECK(pGetList(&IID_IStorageItemAccessList_t, (void **)g_na_page) == E_POINTER, "GetSysList(NA)");
                            XMM_GUARD_END("GetSystemPersistedStorageItemList");
                            void *al = NULL;
                            hr = pGetList(&IID_IStorageItemAccessList_t, &al);
                            CHECK(hr == S_OK && al != NULL, "GetSysList(RW) hr=0x%08lx", (unsigned long)hr);
                            if (SUCCEEDED(hr) && al) {
                                check_inspectable_fault_safe("StorageItemAccessList", al);
                                void **avt = *(void ***)al;
                                typedef HRESULT (WINAPI *fn_AddDef)(void *, void *, HSTRING_t *);
                                typedef HRESULT (WINAPI *fn_GetMax)(void *, uint32_t *);
                                typedef HRESULT (WINAPI *fn_GetEntries)(void *, void **);
                                fn_AddDef add_def = (fn_AddDef)avt[6];
                                fn_GetEntries get_entries = (fn_GetEntries)avt[20];
                                fn_GetMax get_max = (fn_GetMax)avt[21];
                                HSTRING_t tok = NULL;
                                uint32_t max_it = 0;
                                CHECK(add_def(al, sitem, (HSTRING_t *)g_ro_page) == E_POINTER, "AccessList Add(RO)");
                                CHECK(add_def(al, sitem, (HSTRING_t *)g_na_page) == E_POINTER, "AccessList Add(NA)");
                                CHECK(add_def(al, sitem, &tok) == S_OK && tok != NULL, "AccessList Add(RW)");
                                CHECK(get_max(al, (uint32_t *)g_ro_page) == E_POINTER, "AccessList get_Max(RO)");
                                CHECK(get_max(al, &max_it) == S_OK && max_it > 0, "AccessList get_Max(RW)");
                                CHECK(get_entries(al, (void **)g_ro_page) == E_POINTER, "AccessList get_Entries(RO)");
                                void *ev = NULL;
                                CHECK(get_entries(al, &ev) == S_OK && ev != NULL, "AccessList get_Entries(RW)");
                                if (ev) {
                                    check_inspectable_fault_safe("AccessListEntryView", ev);
                                    ((IUnknown *)ev)->lpVtbl->Release((IUnknown *)ev);
                                }
                                if (tok) pWinDeleteStr(tok);
                                ((IUnknown *)al)->lpVtbl->Release((IUnknown *)al);
                            }
                        }
                        ((IUnknown *)sitem)->lpVtbl->Release((IUnknown *)sitem);
                    }
                    ((IUnknown *)sfile)->lpVtbl->Release((IUnknown *)sfile);
                }
                ((IUnknown *)op)->lpVtbl->Release((IUnknown *)op);
            }
            pWinDeleteStr(hs_file);
            ((IUnknown *)fstat)->lpVtbl->Release((IUnknown *)fstat);
        }
        ((IUnknown *)file_af)->lpVtbl->Release((IUnknown *)file_af);
    }
    pWinDeleteStr(cls_file);

    /* 1d. Windows.Storage.ApplicationData (Win11 unpackaged returns APPMODEL_ERROR_NO_PACKAGE=0x80073d54)
     * plus Windows.Storage.Streams.InMemoryRandomAccessStream & STORAGE_CEnumFiles_CreateInstance */
    if (pRoGetAF) {
        HSTRING_t cls_ad = make_hs(L"Windows.Storage.ApplicationData");
        void *ad_stat = NULL;
        hr = pRoGetAF(cls_ad, &IID_IApplicationDataStatics_t, &ad_stat);
        if (SUCCEEDED(hr) && ad_stat) {
            typedef HRESULT (WINAPI *fn_get_Current)(void *, void **);
            fn_get_Current get_cur = (fn_get_Current)(*(void ***)ad_stat)[6];
            const HRESULT HR_NO_PKG = (HRESULT)0x80073d54L;
            HRESULT h_null = get_cur(ad_stat, NULL);
            HRESULT h_ro = get_cur(ad_stat, (void **)g_ro_page);
            HRESULT h_na = get_cur(ad_stat, (void **)g_na_page);
            CHECK(h_null == E_POINTER || h_null == E_INVALIDARG || h_null == HR_NO_PKG,
                  "ApplicationData::get_Current(NULL) hr=0x%08lx", (unsigned long)h_null);
            CHECK(h_ro == E_POINTER || h_ro == E_INVALIDARG || h_ro == HR_NO_PKG,
                  "ApplicationData::get_Current(RO) hr=0x%08lx", (unsigned long)h_ro);
            CHECK(h_na == E_POINTER || h_na == E_INVALIDARG || h_na == HR_NO_PKG,
                  "ApplicationData::get_Current(NA) hr=0x%08lx", (unsigned long)h_na);
            void *ad = NULL;
            hr = get_cur(ad_stat, &ad);
            CHECK((hr == S_OK && ad != NULL) || hr == HR_NO_PKG, "ApplicationData::get_Current(RW) hr=0x%08lx", (unsigned long)hr);
            if (SUCCEEDED(hr) && ad) {
                check_qi_fault_safe("ApplicationData", (IUnknown *)ad, &IID_IInspectable_t);
                ((IUnknown *)ad)->lpVtbl->Release((IUnknown *)ad);
            }
            ((IUnknown *)ad_stat)->lpVtbl->Release((IUnknown *)ad_stat);
        }
        pWinDeleteStr(cls_ad);
    }

    /* 1d2. Windows.Storage.Streams.InMemoryRandomAccessStream via DllGetActivationFactory */
    {
        HSTRING_t cls_ras = make_hs(L"Windows.Storage.Streams.InMemoryRandomAccessStream");
        void *ras_af = NULL;
        hr = pWsGetAF(cls_ras, &ras_af);
        CHECK(hr == S_OK && ras_af != NULL, "DllGetAF(InMemoryRandomAccessStream) hr=0x%08lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && ras_af) {
            typedef HRESULT (WINAPI *fn_ActivateInstance)(void *, void **);
            fn_ActivateInstance act = (fn_ActivateInstance)(*(void ***)ras_af)[6];
            void *ras = NULL;
            XMM_GUARD_BEGIN();
            CHECK(act(ras_af, NULL) == E_POINTER, "InMemoryRAS::ActivateInstance(NULL)");
            CHECK(act(ras_af, (void **)g_ro_page) == E_POINTER, "InMemoryRAS::ActivateInstance(RO)");
            CHECK(act(ras_af, (void **)g_na_page) == E_POINTER, "InMemoryRAS::ActivateInstance(NA)");
            CHECK(act(ras_af, &ras) == S_OK && ras != NULL, "InMemoryRAS::ActivateInstance(RW)");
            XMM_GUARD_END("InMemoryRAS::ActivateInstance");
            if (ras) {
                check_qi_fault_safe("InMemoryRAS", (IUnknown *)ras, &IID_IInspectable_t);
                check_inspectable_fault_safe("InMemoryRAS", ras);
                ((IUnknown *)ras)->lpVtbl->Release((IUnknown *)ras);
            }
            ((IUnknown *)ras_af)->lpVtbl->Release((IUnknown *)ras_af);
        }
        pWinDeleteStr(cls_ras);
    }

    /* 1e. Key windows.storage.dll flat exports fault safety + XMM preservation */
    fn_SHKnownFolderFromCSIDL pFromCsidl = (fn_SHKnownFolderFromCSIDL)(void *)GetProcAddress(hWs, "SHKnownFolderFromCSIDL");
    fn_SHKnownFolderToCSIDL pToCsidl = (fn_SHKnownFolderToCSIDL)(void *)GetProcAddress(hWs, "SHKnownFolderToCSIDL");
    fn_GetFindDataForPath pGetFind = (fn_GetFindDataForPath)(void *)GetProcAddress(hWs, "GetFindDataForPath");
    fn_CreateInstance pSiaCreate = (fn_CreateInstance)(void *)GetProcAddress(hWs, "CShellItemArray_CreateInstance");
    if (pFromCsidl && pToCsidl) {
        GUID kf = {0};
        int csidl = -1;
        XMM_GUARD_BEGIN();
        CHECK(pFromCsidl(CSIDL_PERSONAL, NULL) == E_POINTER, "SHKnownFolderFromCSIDL(NULL)");
        CHECK(pFromCsidl(CSIDL_PERSONAL, (GUID *)g_ro_page) == E_POINTER, "SHKnownFolderFromCSIDL(RO)");
        CHECK(pFromCsidl(CSIDL_PERSONAL, (GUID *)g_na_page) == E_POINTER, "SHKnownFolderFromCSIDL(NA)");
        CHECK(pFromCsidl(CSIDL_PERSONAL, &kf) == S_OK, "SHKnownFolderFromCSIDL(RW)");
        CHECK(pToCsidl(&kf, NULL) == E_POINTER, "SHKnownFolderToCSIDL(NULL)");
        CHECK(pToCsidl(&kf, (int *)g_ro_page) == E_POINTER, "SHKnownFolderToCSIDL(RO)");
        CHECK(pToCsidl(&kf, (int *)g_na_page) == E_POINTER, "SHKnownFolderToCSIDL(NA)");
        CHECK(pToCsidl(&kf, &csidl) == S_OK && csidl == CSIDL_PERSONAL, "SHKnownFolderToCSIDL(RW)");
        XMM_GUARD_END("SHKnownFolder*");
    }
    if (pGetFind) {
        WIN32_FIND_DATAW fd;
        memset(&fd, 0, sizeof(fd));
        CHECK(pGetFind(tmp_file, NULL) == E_POINTER, "GetFindDataForPath(NULL)");
        CHECK(pGetFind(tmp_file, g_ro_page) == E_POINTER, "GetFindDataForPath(RO)");
        CHECK(pGetFind(tmp_file, g_na_page) == E_POINTER, "GetFindDataForPath(NA)");
        CHECK(pGetFind(tmp_file, &fd) == S_OK, "GetFindDataForPath(RW)");
    }
    if (pSiaCreate) {
        XMM_GUARD_BEGIN();
        CHECK(pSiaCreate(NULL, &IID_IUnknown, NULL) == E_POINTER, "CShellItemArray_CreateInstance(NULL)");
        CHECK(pSiaCreate(NULL, &IID_IUnknown, (void **)g_ro_page) == E_POINTER, "CShellItemArray_CreateInstance(RO)");
        CHECK(pSiaCreate(NULL, &IID_IUnknown, (void **)g_na_page) == E_POINTER, "CShellItemArray_CreateInstance(NA)");
        XMM_GUARD_END("CShellItemArray_CreateInstance");
        void *sia = NULL;
        hr = pSiaCreate(NULL, &IID_IUnknown, &sia);
        CHECK(hr == S_OK && sia != NULL, "CShellItemArray_CreateInstance(RW) hr=0x%08lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && sia) {
            check_qi_fault_safe("EmptyShellItemArray", (IUnknown *)sia, &IID_IUnknown);
            ((IUnknown *)sia)->lpVtbl->Release((IUnknown *)sia);
        }
    }

    DeleteFileW(tmp_file);
}

/* ---- 2. MSXML ---- */
static void test_msxml(void)
{
    /* 2a. msxml6.dll DllGetActivationFactory */
    HMODULE hMsx = LoadLibraryW(L"msxml6.dll");
    CHECK(hMsx != NULL, "LoadLibraryW(msxml6.dll)");
    if (hMsx) {
        fn_DllGetActivationFactory pAf = (fn_DllGetActivationFactory)(void *)GetProcAddress(hMsx, "DllGetActivationFactory");
        if (pAf) {
            CHECK(pAf(NULL, NULL) == E_POINTER, "msxml6 DllGetActivationFactory(NULL)");
            CHECK(pAf(NULL, (void **)g_ro_page) == E_POINTER, "msxml6 DllGetActivationFactory(RO)");
            CHECK(pAf(NULL, (void **)g_na_page) == E_POINTER, "msxml6 DllGetActivationFactory(NA)");
        }
    }

    /* 2b. IXMLDOMDocument2 (MSXML 6.0) */
    IXMLDOMDocument2 *doc = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_DOMDocument60, NULL, CLSCTX_INPROC_SERVER, &IID_IXMLDOMDocument2, (void **)&doc);
    CHECK(hr == S_OK && doc != NULL, "CoCreateInstance(DOMDocument60) hr=0x%08lx", (unsigned long)hr);
    if (FAILED(hr) || !doc) return;

    check_qi_fault_safe("DOMDoc60 IXMLDOMDocument2", (IUnknown *)doc, &IID_IXMLDOMDocument2);
    check_qi_fault_safe("DOMDoc60 IXMLDOMNode", (IUnknown *)doc, &IID_IXMLDOMNode);
    check_qi_fault_safe("DOMDoc60 IDispatch", (IUnknown *)doc, &IID_IDispatch);

    /* GetTypeInfoCount & GetTypeInfo */
    UINT tic = 0;
    ITypeInfo *ti = NULL;
    XMM_GUARD_BEGIN();
    CHECK(IXMLDOMDocument2_GetTypeInfoCount(doc, NULL) == E_POINTER, "Doc GetTypeInfoCount(NULL)");
    CHECK(IXMLDOMDocument2_GetTypeInfoCount(doc, (UINT *)g_ro_page) == E_POINTER, "Doc GetTypeInfoCount(RO)");
    CHECK(IXMLDOMDocument2_GetTypeInfoCount(doc, (UINT *)g_na_page) == E_POINTER, "Doc GetTypeInfoCount(NA)");
    CHECK(IXMLDOMDocument2_GetTypeInfoCount(doc, &tic) == S_OK && tic == 1, "Doc GetTypeInfoCount(RW)");
    CHECK(IXMLDOMDocument2_GetTypeInfo(doc, 0, 0, NULL) == E_POINTER, "Doc GetTypeInfo(NULL)");
    CHECK(IXMLDOMDocument2_GetTypeInfo(doc, 0, 0, (ITypeInfo **)g_ro_page) == E_POINTER, "Doc GetTypeInfo(RO)");
    CHECK(IXMLDOMDocument2_GetTypeInfo(doc, 0, 0, (ITypeInfo **)g_na_page) == E_POINTER, "Doc GetTypeInfo(NA)");
    CHECK(IXMLDOMDocument2_GetTypeInfo(doc, 0, 0, &ti) == S_OK && ti != NULL, "Doc GetTypeInfo(RW)");
    XMM_GUARD_END("Doc TypeInfo");
    if (ti) {
        check_qi_fault_safe("MsxTypeInfo", (IUnknown *)ti, &IID_ITypeInfo);
        ITypeInfo_Release(ti);
    }

    /* loadXML fault safety + valid load */
    BSTR xml = SysAllocString(L"<root id=\"r1\" xmlns:p=\"urn:test\"><item a=\"1\">hello</item></root>");
    VARIANT_BOOL ok = VARIANT_FALSE;
    CHECK(FAILED(IXMLDOMDocument2_loadXML(doc, xml, (VARIANT_BOOL *)g_ro_page)), "loadXML(RO ok)");
    CHECK(FAILED(IXMLDOMDocument2_loadXML(doc, xml, (VARIANT_BOOL *)g_na_page)), "loadXML(NA ok)");
    hr = IXMLDOMDocument2_loadXML(doc, xml, &ok);
    CHECK(hr == S_OK && ok == VARIANT_TRUE, "loadXML(RW) hr=0x%08lx ok=%d", (unsigned long)hr, (int)ok);
    SysFreeString(xml);

    /* Win11 invalid-argument *out preservation: createElement(L"") must NOT clobber sentinel */
    {
        IXMLDOMElement *sentinel = (IXMLDOMElement *)(uintptr_t)0xCAFEBABEu;
        BSTR empty = SysAllocString(L"");
        hr = IXMLDOMDocument2_createElement(doc, empty, &sentinel);
        CHECK(hr == E_FAIL && sentinel == (IXMLDOMElement *)(uintptr_t)0xCAFEBABEu,
              "createElement(empty) hr=0x%08lx sentinel=%p", (unsigned long)hr, (void *)sentinel);
        SysFreeString(empty);

        BSTR ename = SysAllocString(L"tag");
        CHECK(IXMLDOMDocument2_createElement(doc, ename, NULL) == E_INVALIDARG, "createElement(NULL)");
        CHECK(FAILED(IXMLDOMDocument2_createElement(doc, ename, (IXMLDOMElement **)g_ro_page)), "createElement(RO)");
        CHECK(FAILED(IXMLDOMDocument2_createElement(doc, ename, (IXMLDOMElement **)g_na_page)), "createElement(NA)");
        SysFreeString(ename);
    }

    /* Document getters: documentElement, parseError, implementation, namespaces, schemas, get_xml, get_text */
    ULONG doc_base = peek_refcount((IUnknown *)doc);
    CHECK(IXMLDOMDocument2_get_documentElement(doc, NULL) == E_INVALIDARG, "get_documentElement(NULL)");
    CHECK(IXMLDOMDocument2_get_documentElement(doc, (IXMLDOMElement **)g_ro_page) == E_POINTER, "get_documentElement(RO)");
    CHECK(IXMLDOMDocument2_get_documentElement(doc, (IXMLDOMElement **)g_na_page) == E_POINTER, "get_documentElement(NA)");
    CHECK(peek_refcount((IUnknown *)doc) == doc_base, "get_documentElement ref leak");

    CHECK(IXMLDOMDocument2_get_parseError(doc, NULL) == E_INVALIDARG, "get_parseError(NULL)");
    CHECK(IXMLDOMDocument2_get_parseError(doc, (IXMLDOMParseError **)g_ro_page) == E_POINTER, "get_parseError(RO)");
    CHECK(IXMLDOMDocument2_get_parseError(doc, (IXMLDOMParseError **)g_na_page) == E_POINTER, "get_parseError(NA)");
    CHECK(IXMLDOMDocument2_get_implementation(doc, NULL) == E_INVALIDARG, "get_implementation(NULL)");
    CHECK(IXMLDOMDocument2_get_implementation(doc, (IXMLDOMImplementation **)g_ro_page) == E_POINTER, "get_implementation(RO)");
    CHECK(IXMLDOMDocument2_get_namespaces(doc, NULL) == E_POINTER, "get_namespaces(NULL)");
    CHECK(IXMLDOMDocument2_get_namespaces(doc, (IXMLDOMSchemaCollection **)g_ro_page) == E_POINTER, "get_namespaces(RO)");
    CHECK(IXMLDOMDocument2_get_schemas(doc, NULL) == E_INVALIDARG, "get_schemas(NULL)");
    CHECK(IXMLDOMDocument2_get_schemas(doc, (VARIANT *)g_ro_page) == E_POINTER, "get_schemas(RO)");

    /* ParseError methods */
    IXMLDOMParseError *pe = NULL;
    CHECK(IXMLDOMDocument2_get_parseError(doc, &pe) == S_OK && pe != NULL, "get_parseError(RW)");
    if (pe) {
        LONG code = -1, line = -1;
        BSTR reason = NULL;
        XMM_GUARD_BEGIN();
        CHECK(IXMLDOMParseError_get_errorCode(pe, NULL) == E_INVALIDARG, "PE get_errorCode(NULL)");
        CHECK(IXMLDOMParseError_get_errorCode(pe, (LONG *)g_ro_page) == E_POINTER, "PE get_errorCode(RO)");
        CHECK(IXMLDOMParseError_get_errorCode(pe, (LONG *)g_na_page) == E_POINTER, "PE get_errorCode(NA)");
        CHECK(IXMLDOMParseError_get_errorCode(pe, &code) == S_FALSE && code == 0, "PE get_errorCode(RW)");
        CHECK(IXMLDOMParseError_get_line(pe, (LONG *)g_ro_page) == E_POINTER, "PE get_line(RO)");
        CHECK(IXMLDOMParseError_get_line(pe, &line) == S_OK && line == 0, "PE get_line(RW)");
        CHECK(IXMLDOMParseError_get_reason(pe, (BSTR *)g_ro_page) == E_POINTER, "PE get_reason(RO)");
        CHECK(IXMLDOMParseError_get_reason(pe, &reason) == S_FALSE && reason == NULL, "PE get_reason(RW)");
        XMM_GUARD_END("ParseError getters");
        IXMLDOMParseError_Release(pe);
    }

    /* 2c. IXMLDOMElement + IXMLDOMNode + IXMLDOMNamedNodeMap + IXMLDOMNodeList */
    IXMLDOMElement *root = NULL;
    hr = IXMLDOMDocument2_get_documentElement(doc, &root);
    CHECK(hr == S_OK && root != NULL, "get_documentElement(RW) hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && root) {
        check_qi_fault_safe("Element->IXMLDOMNode", (IUnknown *)root, &IID_IXMLDOMNode);
        check_qi_fault_safe("Element->IXMLDOMElement", (IUnknown *)root, &IID_IXMLDOMElement);

        BSTR b = NULL;
        VARIANT v;
        DOMNodeType nt = 0;
        VARIANT_BOOL vb = VARIANT_FALSE;
        XMM_GUARD_BEGIN();
        CHECK(IXMLDOMElement_get_tagName(root, NULL) == E_INVALIDARG, "Elem get_tagName(NULL)");
        CHECK(FAILED(IXMLDOMElement_get_tagName(root, (BSTR *)g_ro_page)), "Elem get_tagName(RO)");
        CHECK(FAILED(IXMLDOMElement_get_tagName(root, (BSTR *)g_na_page)), "Elem get_tagName(NA)");
        CHECK(IXMLDOMElement_get_tagName(root, &b) == S_OK && b && wcscmp(b, L"root") == 0, "Elem get_tagName(RW)");
        if (b) { SysFreeString(b); b = NULL; }

        CHECK(IXMLDOMElement_get_nodeType(root, NULL) == E_INVALIDARG, "Elem get_nodeType(NULL)");
        CHECK(IXMLDOMElement_get_nodeType(root, (DOMNodeType *)g_ro_page) == E_POINTER, "Elem get_nodeType(RO)");
        CHECK(IXMLDOMElement_get_nodeType(root, &nt) == S_OK && nt == NODE_ELEMENT, "Elem get_nodeType(RW)");

        CHECK(IXMLDOMElement_get_nodeValue(root, NULL) == E_INVALIDARG, "Elem get_nodeValue(NULL)");
        CHECK(IXMLDOMElement_get_nodeValue(root, (VARIANT *)g_ro_page) == E_POINTER, "Elem get_nodeValue(RO)");
        VariantInit(&v);
        CHECK(IXMLDOMElement_get_nodeValue(root, &v) == S_FALSE && v.vt == VT_NULL, "Elem get_nodeValue(RW)");

        CHECK(IXMLDOMElement_get_nodeTypedValue(root, NULL) == E_INVALIDARG, "Elem get_nodeTypedValue(NULL)");
        CHECK(IXMLDOMElement_get_nodeTypedValue(root, (VARIANT *)g_ro_page) == E_POINTER, "Elem get_nodeTypedValue(RO)");
        VariantInit(&v);
        CHECK(IXMLDOMElement_get_nodeTypedValue(root, &v) == S_OK && v.vt == VT_BSTR, "Elem get_nodeTypedValue(RW)");
        VariantClear(&v);

        CHECK(IXMLDOMElement_hasChildNodes(root, NULL) == E_INVALIDARG, "Elem hasChildNodes(NULL)");
        CHECK(IXMLDOMElement_hasChildNodes(root, (VARIANT_BOOL *)g_ro_page) == E_POINTER, "Elem hasChildNodes(RO)");
        CHECK(IXMLDOMElement_hasChildNodes(root, &vb) == S_OK && vb == VARIANT_TRUE, "Elem hasChildNodes(RW)");

        CHECK(IXMLDOMElement_get_xml(root, NULL) == E_INVALIDARG, "Elem get_xml(NULL)");
        CHECK(IXMLDOMElement_get_xml(root, (BSTR *)g_ro_page) == E_POINTER, "Elem get_xml(RO)");
        CHECK(IXMLDOMElement_get_xml(root, (BSTR *)g_na_page) == E_POINTER, "Elem get_xml(NA)");
        CHECK(IXMLDOMElement_get_xml(root, &b) == S_OK && b != NULL, "Elem get_xml(RW)");
        if (b) { SysFreeString(b); b = NULL; }

        CHECK(IXMLDOMElement_get_text(root, NULL) == E_INVALIDARG, "Elem get_text(NULL)");
        CHECK(IXMLDOMElement_get_text(root, (BSTR *)g_ro_page) == E_POINTER, "Elem get_text(RO)");
        CHECK(IXMLDOMElement_get_text(root, &b) == S_OK && b && wcscmp(b, L"hello") == 0, "Elem get_text(RW)");
        if (b) { SysFreeString(b); b = NULL; }
        XMM_GUARD_END("Element/Node getters");

        /* getAttribute VARIANT fault safety */
        BSTR aname = SysAllocString(L"id");
        CHECK(IXMLDOMElement_getAttribute(root, aname, NULL) == E_INVALIDARG, "Elem getAttribute(NULL)");
        CHECK(IXMLDOMElement_getAttribute(root, aname, (VARIANT *)g_ro_page) == E_POINTER, "Elem getAttribute(RO)");
        CHECK(IXMLDOMElement_getAttribute(root, aname, (VARIANT *)g_na_page) == E_POINTER, "Elem getAttribute(NA)");
        VariantInit(&v);
        CHECK(IXMLDOMElement_getAttribute(root, aname, &v) == S_OK && v.vt == VT_BSTR && wcscmp(v.bstrVal, L"r1") == 0,
              "Elem getAttribute(RW)");
        VariantClear(&v);
        SysFreeString(aname);

        /* Child/ownerDocument/selectSingleNode/selectNodes fault safety */
        BSTR xpath = SysAllocString(L"item");
        CHECK(IXMLDOMElement_get_firstChild(root, NULL) == E_INVALIDARG, "Elem get_firstChild(NULL)");
        CHECK(IXMLDOMElement_get_firstChild(root, (IXMLDOMNode **)g_ro_page) == E_POINTER, "Elem get_firstChild(RO)");
        CHECK(IXMLDOMElement_get_ownerDocument(root, (IXMLDOMDocument **)g_ro_page) == E_POINTER, "Elem get_ownerDocument(RO)");
        CHECK(IXMLDOMElement_selectSingleNode(root, xpath, NULL) == E_INVALIDARG, "Elem selectSingleNode(NULL)");
        CHECK(IXMLDOMElement_selectSingleNode(root, xpath, (IXMLDOMNode **)g_ro_page) == E_POINTER, "Elem selectSingleNode(RO)");
        CHECK(IXMLDOMElement_selectNodes(root, xpath, NULL) == E_INVALIDARG, "Elem selectNodes(NULL)");
        CHECK(IXMLDOMElement_selectNodes(root, xpath, (IXMLDOMNodeList **)g_ro_page) == E_POINTER, "Elem selectNodes(RO)");
        SysFreeString(xpath);

        /* IXMLDOMNamedNodeMap (AttrMap) fault safety & Win11 NULL-name *out preservation */
        IXMLDOMNamedNodeMap *attrs = NULL;
        CHECK(IXMLDOMElement_get_attributes(root, NULL) == E_INVALIDARG, "Elem get_attributes(NULL)");
        CHECK(IXMLDOMElement_get_attributes(root, (IXMLDOMNamedNodeMap **)g_ro_page) == E_POINTER, "Elem get_attributes(RO)");
        CHECK(IXMLDOMElement_get_attributes(root, &attrs) == S_OK && attrs != NULL, "Elem get_attributes(RW)");
        if (attrs) {
            check_qi_fault_safe("AttrMap", (IUnknown *)attrs, &IID_IXMLDOMNamedNodeMap);
            LONG len = -1;
            XMM_GUARD_BEGIN();
            CHECK(IXMLDOMNamedNodeMap_get_length(attrs, NULL) == E_INVALIDARG, "AttrMap get_length(NULL)");
            CHECK(IXMLDOMNamedNodeMap_get_length(attrs, (LONG *)g_ro_page) == E_POINTER, "AttrMap get_length(RO)");
            CHECK(IXMLDOMNamedNodeMap_get_length(attrs, &len) == S_OK && len == 2, "AttrMap get_length(RW) len=%ld", (long)len);
            XMM_GUARD_END("AttrMap get_length");

            CHECK(IXMLDOMNamedNodeMap_get_item(attrs, 0, NULL) == E_INVALIDARG, "AttrMap get_item(NULL)");
            CHECK(IXMLDOMNamedNodeMap_get_item(attrs, 0, (IXMLDOMNode **)g_ro_page) == E_POINTER, "AttrMap get_item(RO)");
            CHECK(IXMLDOMNamedNodeMap_get_item(attrs, 0, (IXMLDOMNode **)g_na_page) == E_POINTER, "AttrMap get_item(NA)");
            CHECK(IXMLDOMNamedNodeMap_nextNode(attrs, (IXMLDOMNode **)g_ro_page) == E_POINTER, "AttrMap nextNode(RO)");
            CHECK(IXMLDOMNamedNodeMap__newEnum(attrs, NULL) == E_INVALIDARG, "AttrMap get__newEnum(NULL)");
            CHECK(IXMLDOMNamedNodeMap__newEnum(attrs, (IUnknown **)g_ro_page) == E_POINTER, "AttrMap get__newEnum(RO)");

            /* Win11 parity: getQualifiedItem(NULL, ...) leaves *out untouched */
            IXMLDOMNode *sent = (IXMLDOMNode *)(uintptr_t)0xFEEDFACEu;
            CHECK(IXMLDOMNamedNodeMap_getQualifiedItem(attrs, NULL, NULL, &sent) == E_INVALIDARG &&
                  sent == (IXMLDOMNode *)(uintptr_t)0xFEEDFACEu, "AttrMap getQualifiedItem(NULL name) clobbered *out");

            IXMLDOMNode *item0 = NULL;
            CHECK(IXMLDOMNamedNodeMap_get_item(attrs, 0, &item0) == S_OK && item0 != NULL, "AttrMap get_item(0)");
            if (item0) IXMLDOMNode_Release(item0);
            IXMLDOMNamedNodeMap_Release(attrs);
        }

        /* IXMLDOMNodeList fault safety */
        IXMLDOMNodeList *kids = NULL;
        CHECK(IXMLDOMElement_get_childNodes(root, NULL) == E_INVALIDARG, "Elem get_childNodes(NULL)");
        CHECK(IXMLDOMElement_get_childNodes(root, (IXMLDOMNodeList **)g_ro_page) == E_POINTER, "Elem get_childNodes(RO)");
        CHECK(IXMLDOMElement_get_childNodes(root, &kids) == S_OK && kids != NULL, "Elem get_childNodes(RW)");
        if (kids) {
            check_qi_fault_safe("NodeList", (IUnknown *)kids, &IID_IXMLDOMNodeList);
            LONG klen = -1;
            CHECK(IXMLDOMNodeList_get_length(kids, NULL) == E_INVALIDARG, "NodeList get_length(NULL)");
            CHECK(IXMLDOMNodeList_get_length(kids, (LONG *)g_ro_page) == E_POINTER, "NodeList get_length(RO)");
            CHECK(IXMLDOMNodeList_get_length(kids, &klen) == S_OK && klen == 1, "NodeList get_length(RW)");
            CHECK(IXMLDOMNodeList_get_item(kids, 0, (IXMLDOMNode **)g_ro_page) == E_POINTER, "NodeList get_item(RO)");
            CHECK(IXMLDOMNodeList_nextNode(kids, (IXMLDOMNode **)g_ro_page) == E_POINTER, "NodeList nextNode(RO)");
            IXMLDOMNodeList_Release(kids);
        }

        IXMLDOMElement_Release(root);
    }

    /* 2d. XMLSchemaCache60 & XSLTemplate60 */
    {
        IXMLDOMSchemaCollection2 *sc = NULL;
        hr = CoCreateInstance(&CLSID_XMLSchemaCache60, NULL, CLSCTX_INPROC_SERVER, &IID_IXMLDOMSchemaCollection2, (void **)&sc);
        CHECK(hr == S_OK && sc != NULL, "CoCreateInstance(XMLSchemaCache60) hr=0x%08lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && sc) {
            check_qi_fault_safe("SchemaCache60", (IUnknown *)sc, &IID_IXMLDOMSchemaCollection2);
            LONG slen = -1;
            CHECK(IXMLDOMSchemaCollection2_get_length(sc, NULL) == E_POINTER, "SchemaCache get_length(NULL)");
            CHECK(IXMLDOMSchemaCollection2_get_length(sc, (LONG *)g_ro_page) == E_POINTER, "SchemaCache get_length(RO)");
            CHECK(IXMLDOMSchemaCollection2_get_length(sc, &slen) == S_OK && slen == 0, "SchemaCache get_length(RW)");
            CHECK(IXMLDOMSchemaCollection2_get__newEnum(sc, NULL) == E_POINTER, "SchemaCache get__newEnum(NULL)");
            CHECK(IXMLDOMSchemaCollection2_get__newEnum(sc, (IUnknown **)g_ro_page) == E_POINTER, "SchemaCache get__newEnum(RO)");
            IXMLDOMSchemaCollection2_Release(sc);
        }

        IXSLTemplate *tpl = NULL;
        hr = CoCreateInstance(&CLSID_XSLTemplate60, NULL, CLSCTX_INPROC_SERVER, &IID_IXSLTemplate, (void **)&tpl);
        CHECK(hr == S_OK && tpl != NULL, "CoCreateInstance(XSLTemplate60) hr=0x%08lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && tpl) {
            check_qi_fault_safe("XSLTemplate60", (IUnknown *)tpl, &IID_IXSLTemplate);
            CHECK(IXSLTemplate_get_stylesheet(tpl, NULL) == E_INVALIDARG, "XSLTemplate get_stylesheet(NULL)");
            CHECK(IXSLTemplate_get_stylesheet(tpl, (IXMLDOMNode **)g_ro_page) == E_POINTER, "XSLTemplate get_stylesheet(RO)");
            CHECK(IXSLTemplate_createProcessor(tpl, NULL) == E_INVALIDARG, "XSLTemplate createProcessor(NULL)");
            CHECK(IXSLTemplate_createProcessor(tpl, (IXSLProcessor **)g_ro_page) == E_POINTER, "XSLTemplate createProcessor(RO)");
            IXSLTemplate_Release(tpl);
        }
    }

    /* 2e. Multi-out-param non-clobbering: GetInterfaceSafetyOptions & ITypeInfo::GetDocumentation */
    {
        static const GUID IID_IObjectSafety_t = { 0xcb5bdc81, 0x93c1, 0x11cf, { 0x8f,0x20,0x00,0x80,0x5f,0x2c,0xd0,0x64 } };
        void *os = NULL;
        if (SUCCEEDED(IXMLDOMDocument2_QueryInterface(doc, &IID_IObjectSafety_t, &os)) && os) {
            typedef HRESULT (WINAPI *fn_GetSafety)(void *, const GUID *, DWORD *, DWORD *);
            fn_GetSafety get_s = (fn_GetSafety)(*(void ***)os)[3];
            DWORD sup = 0x12345678u, en = 0x87654321u;
            CHECK(get_s(os, &IID_IDispatch, &sup, NULL) == E_POINTER && sup == 0x12345678u,
                  "GetInterfaceSafetyOptions(rw, NULL) preserves *supported");
            CHECK(get_s(os, &IID_IDispatch, &sup, (DWORD *)g_ro_page) == E_POINTER && sup == 0x12345678u,
                  "GetInterfaceSafetyOptions(rw, RO) preserves *supported");
            CHECK(get_s(os, (const GUID *)g_na_page, &sup, &en) == E_POINTER && sup == 0x12345678u && en == 0x87654321u,
                  "GetInterfaceSafetyOptions(NA riid) preserves outs");
            CHECK(get_s(os, &IID_IDispatch, &sup, &en) == S_OK && sup != 0,
                  "GetInterfaceSafetyOptions(rw, rw) S_OK");
            ((IUnknown *)os)->lpVtbl->Release((IUnknown *)os);
        }
        ITypeInfo *ti = NULL;
        if (SUCCEEDED(IXMLDOMDocument2_GetTypeInfo(doc, 0, 0, &ti)) && ti) {
            BSTR sent = (BSTR)(uintptr_t)0x1234;
            CHECK(ITypeInfo_GetDocumentation(ti, -1, &sent, NULL, (DWORD *)g_ro_page, NULL) == E_POINTER &&
                  sent == (BSTR)(uintptr_t)0x1234,
                  "ITypeInfo::GetDocumentation(rw, RO helpCtx) preserves *pName");
            ITypeInfo_Release(ti);
        }
    }

    CHECK(IXMLDOMDocument2_Release(doc) == 0, "DOMDoc60 final release != 0");
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%08lx", (unsigned long)hr);

    g_ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    g_na_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(g_ro_page != NULL && g_na_page != NULL, "VirtualAlloc RO/NA pages");
    if (!g_ro_page || !g_na_page) return 1;
    DWORD oldp = 0;
    CHECK(VirtualProtect(g_ro_page, 4096, PAGE_READONLY, &oldp), "VirtualProtect PAGE_READONLY");

    test_windows_storage();
    test_msxml();

    VirtualFree(g_ro_page, 0, MEM_RELEASE);
    VirtualFree(g_na_page, 0, MEM_RELEASE);
    CoUninitialize();

    if (g_fails != 0) {
        fprintf(stderr, "TEST_H85_P3_COM6_1440 FAILED (%d/%d checks failed)\n", g_fails, g_checks);
        return 1;
    }
    printf("TEST_H85_P3_COM6_1440 OK (%d checks)\n", g_checks);
    return 0;
}
