/* fusion.dll: GetCachePath, ClearDownloadCache, InitializeFusion, CopyPDBs,
 * CreateApplicationContext, CreateInstallReferenceEnum, CreateAssemblyNameObject
 * (IAssemblyName), CreateAssemblyCache (IAssemblyCache / IAssemblyCacheItem),
 * and CreateAssemblyEnum (IAssemblyEnum). */
#define COBJMACROS
#include <initguid.h>
#include <windows.h>
#include <ole2.h>
#include <fusion.h>
#include <corerror.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int fail = 0;
#define CHECK(c) do { if (!(c)) { fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); fail++; } } while (0)

/* Pin Windows ABI sizes & offsets on both x64 and i386 */
_Static_assert(sizeof(FUSION_INSTALL_REFERENCE) == (sizeof(void *) == 8 ? 40 : 32), "FUSION_INSTALL_REFERENCE size");
_Static_assert(offsetof(FUSION_INSTALL_REFERENCE, cbSize) == 0, "FUSION_INSTALL_REFERENCE::cbSize");
_Static_assert(offsetof(FUSION_INSTALL_REFERENCE, dwFlags) == 4, "FUSION_INSTALL_REFERENCE::dwFlags");
_Static_assert(offsetof(FUSION_INSTALL_REFERENCE, guidScheme) == 8, "FUSION_INSTALL_REFERENCE::guidScheme");
_Static_assert(offsetof(FUSION_INSTALL_REFERENCE, szIdentifier) == 24, "FUSION_INSTALL_REFERENCE::szIdentifier");
_Static_assert(offsetof(FUSION_INSTALL_REFERENCE, szNonCannonicalData) == (sizeof(void *) == 8 ? 32 : 28),
               "FUSION_INSTALL_REFERENCE::szNonCannonicalData");

_Static_assert(sizeof(ASSEMBLY_INFO) == (sizeof(void *) == 8 ? 32 : 24), "ASSEMBLY_INFO size");
_Static_assert(offsetof(ASSEMBLY_INFO, cbAssemblyInfo) == 0, "ASSEMBLY_INFO::cbAssemblyInfo");
_Static_assert(offsetof(ASSEMBLY_INFO, dwAssemblyFlags) == 4, "ASSEMBLY_INFO::dwAssemblyFlags");
_Static_assert(offsetof(ASSEMBLY_INFO, uliAssemblySizeInKB) == 8, "ASSEMBLY_INFO::uliAssemblySizeInKB");
_Static_assert(offsetof(ASSEMBLY_INFO, pszCurrentAssemblyPathBuf) == 16, "ASSEMBLY_INFO::pszCurrentAssemblyPathBuf");
_Static_assert(offsetof(ASSEMBLY_INFO, cchBuf) == (sizeof(void *) == 8 ? 24 : 20), "ASSEMBLY_INFO::cchBuf");

/* Windows SDK vtable layouts for IInstallReferenceItem, IInstallReferenceEnum, IApplicationContext
 * (mingw-w64 fusion.h defines the IIDs but leaves the method bodies empty). */
typedef struct IInstallReferenceItemFull IInstallReferenceItemFull;
typedef struct IInstallReferenceItemFullVtbl {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(IInstallReferenceItemFull *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(IInstallReferenceItemFull *);
    ULONG   (STDMETHODCALLTYPE *Release)(IInstallReferenceItemFull *);
    HRESULT (STDMETHODCALLTYPE *GetReference)(IInstallReferenceItemFull *, LPFUSION_INSTALL_REFERENCE *, DWORD, LPVOID);
} IInstallReferenceItemFullVtbl;
struct IInstallReferenceItemFull { const IInstallReferenceItemFullVtbl *lpVtbl; };

typedef struct IInstallReferenceEnumFull IInstallReferenceEnumFull;
typedef struct IInstallReferenceEnumFullVtbl {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(IInstallReferenceEnumFull *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(IInstallReferenceEnumFull *);
    ULONG   (STDMETHODCALLTYPE *Release)(IInstallReferenceEnumFull *);
    HRESULT (STDMETHODCALLTYPE *GetNextInstallReferenceItem)(IInstallReferenceEnumFull *, IInstallReferenceItemFull **, DWORD, LPVOID);
} IInstallReferenceEnumFullVtbl;
struct IInstallReferenceEnumFull { const IInstallReferenceEnumFullVtbl *lpVtbl; };

DEFINE_GUID(IID_IApplicationContext_test, 0x7c23ff90, 0x33af, 0x11d3, 0x95, 0xda, 0x00, 0xa0, 0x24, 0xa8, 0x5b, 0x51);
typedef struct IApplicationContextTest IApplicationContextTest;
typedef struct IApplicationContextTestVtbl {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(IApplicationContextTest *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(IApplicationContextTest *);
    ULONG   (STDMETHODCALLTYPE *Release)(IApplicationContextTest *);
    HRESULT (STDMETHODCALLTYPE *SetContextNameObject)(IApplicationContextTest *, IAssemblyName *);
    HRESULT (STDMETHODCALLTYPE *GetContextNameObject)(IApplicationContextTest *, IAssemblyName **);
    HRESULT (STDMETHODCALLTYPE *Set)(IApplicationContextTest *, LPCWSTR, LPVOID, DWORD, DWORD);
    HRESULT (STDMETHODCALLTYPE *Get)(IApplicationContextTest *, LPCWSTR, LPVOID, LPDWORD, DWORD);
    HRESULT (STDMETHODCALLTYPE *GetDynamicDirectory)(IApplicationContextTest *, LPWSTR, LPDWORD);
    HRESULT (STDMETHODCALLTYPE *GetAppCacheDirectory)(IApplicationContextTest *, LPWSTR, LPDWORD);
    HRESULT (STDMETHODCALLTYPE *RegisterKnownAssembly)(IApplicationContextTest *, IAssemblyName *, LPCWSTR, IAssemblyName **);
    HRESULT (STDMETHODCALLTYPE *PrefetchAppConfigFile)(IApplicationContextTest *);
    HRESULT (STDMETHODCALLTYPE *SxsActivateContext)(IApplicationContextTest *, ULONG_PTR *);
    HRESULT (STDMETHODCALLTYPE *SxsDeactivateContext)(IApplicationContextTest *, ULONG_PTR);
} IApplicationContextTestVtbl;
struct IApplicationContextTest { const IApplicationContextTestVtbl *lpVtbl; };

static const GUID IID_DummyBogus = { 0xdeadbeef, 0x1234, 0x5678, { 1, 2, 3, 4, 5, 6, 7, 8 } };
static const GUID FUSION_REFCOUNT_OPAQUE_STRING_GUID_test = {
    0x2ec93463, 0xb0c3, 0x45e1, { 0x83, 0x64, 0x32, 0x7e, 0x96, 0xae, 0xa8, 0x56 }
};

static HRESULT (WINAPI *pInitializeFusion)(void);
static HRESULT (WINAPI *pClearDownloadCache)(void);
static HRESULT (WINAPI *pCopyPDBs)(void *);
static HRESULT (WINAPI *pGetCachePath)(ASM_CACHE_FLAGS, LPWSTR, PDWORD);
static HRESULT (WINAPI *pCreateAssemblyNameObject)(LPASSEMBLYNAME *, LPCWSTR, DWORD, LPVOID);
static HRESULT (WINAPI *pCreateAssemblyCache)(IAssemblyCache **, DWORD);
static HRESULT (WINAPI *pCreateAssemblyEnum)(IAssemblyEnum **, IUnknown *, IAssemblyName *, DWORD, LPVOID);
static HRESULT (WINAPI *pCreateInstallReferenceEnum)(IInstallReferenceEnum **, IAssemblyName *, DWORD, LPVOID);
static HRESULT (WINAPI *pCreateApplicationContext)(IAssemblyName *, void **);

static BOOL mkdir_recursive_w(const WCHAR *path)
{
    WCHAR tmp[MAX_PATH];
    size_t len = wcslen(path);
    if (len == 0 || len >= MAX_PATH) return FALSE;
    wcscpy(tmp, path);
    for (WCHAR *p = tmp; *p; p++) {
        if (*p == L'\\' && p > tmp && p[-1] != L':') {
            *p = 0;
            CreateDirectoryW(tmp, NULL);
            *p = L'\\';
        }
    }
    return CreateDirectoryW(tmp, NULL) || GetLastError() == ERROR_ALREADY_EXISTS;
}

static BOOL write_dummy_file_w(const WCHAR *path, DWORD size)
{
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return FALSE;
    BYTE buf[256];
    memset(buf, 0x5A, sizeof buf);
    DWORD rem = size;
    while (rem > 0) {
        DWORD chunk = rem > sizeof buf ? sizeof buf : rem;
        DWORD written = 0;
        if (!WriteFile(h, buf, chunk, &written, NULL) || written != chunk) {
            CloseHandle(h);
            return FALSE;
        }
        rem -= chunk;
    }
    CloseHandle(h);
    return TRUE;
}

/* Build a minimal valid PE32/MSIL strong-named assembly DLL for InstallAssembly tests.
 * Assembly name: "TitaniaInstAsm", Version=3.4.5.6, Culture="", PublicKey = 16 bytes (0x01..0x10). */
static BOOL write_minimal_clr_assembly(const WCHAR *path)
{
    BYTE img[2048];
    memset(img, 0, sizeof img);

    /* DOS header */
    img[0] = 'M'; img[1] = 'Z';
    *(DWORD *)(img + 60) = 0x80; /* e_lfanew */

    /* NT headers (PE32) at 0x80 */
    BYTE *nt = img + 0x80;
    nt[0] = 'P'; nt[1] = 'E'; nt[2] = 0; nt[3] = 0;
    *(WORD *)(nt + 4) = 0x014c; /* IMAGE_FILE_MACHINE_I386 */
    *(WORD *)(nt + 6) = 1;      /* NumberOfSections */
    *(WORD *)(nt + 20) = 0xE0;  /* SizeOfOptionalHeader */
    *(WORD *)(nt + 22) = 0x2102;/* DLL | EXECUTABLE | 32BIT */

    /* Optional header at 0x98 */
    BYTE *opt = nt + 24;
    *(WORD *)(opt + 0) = 0x010b;  /* PE32 */
    *(DWORD *)(opt + 32) = 0x1000;/* SectionAlignment */
    *(DWORD *)(opt + 36) = 0x200; /* FileAlignment */
    *(DWORD *)(opt + 56) = 0x2000;/* SizeOfImage */
    *(DWORD *)(opt + 60) = 0x200; /* SizeOfHeaders */
    *(DWORD *)(opt + 92) = 16;    /* NumberOfRvaAndSizes */
    /* DataDirectory[14] = COM descriptor (CLR header) at RVA 0x1000, size 72 */
    *(DWORD *)(opt + 96 + 14 * 8)     = 0x1000;
    *(DWORD *)(opt + 96 + 14 * 8 + 4) = 72;

    /* Section header ".text" at 0x178 */
    BYTE *sec = opt + 0xE0;
    memcpy(sec, ".text\0\0\0", 8);
    *(DWORD *)(sec + 8)  = 0x600;  /* VirtualSize */
    *(DWORD *)(sec + 12) = 0x1000; /* VirtualAddress */
    *(DWORD *)(sec + 16) = 0x600;  /* SizeOfRawData */
    *(DWORD *)(sec + 20) = 0x200;  /* PointerToRawData */

    /* CLR header (IMAGE_COR20_HEADER) at file offset 0x200 (RVA 0x1000) */
    BYTE *clr = img + 0x200;
    *(DWORD *)(clr + 0)  = 72;     /* cb */
    *(WORD *)(clr + 4)   = 2;      /* MajorRuntimeVersion */
    *(WORD *)(clr + 6)   = 5;      /* MinorRuntimeVersion (.NET 2.0+) */
    *(DWORD *)(clr + 8)  = 0x1050; /* MetaData.VirtualAddress */
    *(DWORD *)(clr + 12) = 0x200;  /* MetaData.Size */
    *(DWORD *)(clr + 16) = 1;      /* COMIMAGE_FLAGS_ILONLY (MSIL) */

    /* Metadata root (BSJB) at file offset 0x250 (RVA 0x1050) */
    BYTE *md = img + 0x250;
    *(DWORD *)(md + 0)  = 0x424A5342u; /* BSJB */
    *(WORD *)(md + 4)   = 1;           /* MajorVersion */
    *(WORD *)(md + 6)   = 1;           /* MinorVersion */
    *(DWORD *)(md + 12) = 12;          /* VersionLength */
    memcpy(md + 16, "v2.0.50727\0\0", 12);
    *(WORD *)(md + 28)  = 0;           /* Flags */
    *(WORD *)(md + 30)  = 3;           /* Streams: #~, #Strings, #Blob */

    /* Stream headers starting at md + 32 */
    BYTE *sh = md + 32;
    /* #~ at md + 0x80, size 0x60 */
    *(DWORD *)(sh + 0) = 0x80; *(DWORD *)(sh + 4) = 0x60;
    memcpy(sh + 8, "#~\0\0", 4);
    sh += 12;
    /* #Strings at md + 0xE0, size 0x40 */
    *(DWORD *)(sh + 0) = 0xE0; *(DWORD *)(sh + 4) = 0x40;
    memcpy(sh + 8, "#Strings\0\0\0\0", 12);
    sh += 20;
    /* #Blob at md + 0x120, size 0x40 */
    *(DWORD *)(sh + 0) = 0x120; *(DWORD *)(sh + 4) = 0x40;
    memcpy(sh + 8, "#Blob\0\0\0", 8);

    /* #~ stream at md + 0x80 */
    BYTE *tbl = md + 0x80;
    *(BYTE *)(tbl + 4) = 2;  /* MajorVersion */
    *(BYTE *)(tbl + 5) = 0;  /* MinorVersion */
    *(BYTE *)(tbl + 6) = 0;  /* HeapOffsetSizes: 2-byte indices */
    /* MaskValid: bit 0x20 (Assembly table only) */
    *(DWORD *)(tbl + 8)  = 0;
    *(DWORD *)(tbl + 12) = 1u; /* bit 32 = 0x20 */
    /* Row count for table 0x20 = 1 */
    *(DWORD *)(tbl + 24) = 1;
    /* Assembly row at tbl + 28 (22 bytes with 2-byte indices) */
    BYTE *arow = tbl + 28;
    *(DWORD *)(arow + 0)  = 0x8004; /* HashAlgId = SHA1 */
    *(WORD *)(arow + 4)   = 3;      /* MajorVersion */
    *(WORD *)(arow + 6)   = 4;      /* MinorVersion */
    *(WORD *)(arow + 8)   = 5;      /* BuildNumber */
    *(WORD *)(arow + 10)  = 6;      /* RevisionNumber */
    *(DWORD *)(arow + 12) = 0;      /* Flags */
    *(WORD *)(arow + 16)  = 1;      /* PublicKey blob index = 1 */
    *(WORD *)(arow + 18)  = 1;      /* Name string index = 1 */
    *(WORD *)(arow + 20)  = 0;      /* Culture string index = 0 (neutral) */

    /* #Strings heap at md + 0xE0 */
    BYTE *strs = md + 0xE0;
    strs[0] = 0;
    strcpy((char *)(strs + 1), "TitaniaInstAsm");

    /* #Blob heap at md + 0x120 */
    BYTE *blob = md + 0x120;
    blob[0] = 0;
    blob[1] = 16; /* compressed length = 16 bytes */
    for (int i = 0; i < 16; i++) blob[2 + i] = (BYTE)(i + 1);

    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return FALSE;
    DWORD written = 0;
    BOOL ok = WriteFile(h, img, sizeof img, &written, NULL) && written == sizeof img;
    CloseHandle(h);
    return ok;
}

static void test_core_and_get_cache_path(void)
{
    WCHAR windir[MAX_PATH] = { 0 };
    CHECK(GetWindowsDirectoryW(windir, MAX_PATH) > 0);

    CHECK(pInitializeFusion() == S_OK);
    CHECK(pInitializeFusion() == S_OK);

    CHECK(pCopyPDBs(NULL) == E_INVALIDARG);
    CHECK(pCopyPDBs((void *)(uintptr_t)0x1234) == E_NOTIMPL);

    /* NULL pcchPath */
    WCHAR buf[MAX_PATH];
    wcscpy(buf, L"untouched");
    CHECK(pGetCachePath(ASM_CACHE_GAC, NULL, NULL) == E_INVALIDARG);
    CHECK(pGetCachePath(ASM_CACHE_GAC, buf, NULL) == E_INVALIDARG);
    CHECK(wcscmp(buf, L"untouched") == 0);

    /* Invalid / combined flags */
    DWORD cch = MAX_PATH;
    CHECK(pGetCachePath(0, buf, &cch) == E_INVALIDARG);
    CHECK(wcscmp(buf, L"untouched") == 0);
    CHECK(cch == MAX_PATH);
    CHECK(pGetCachePath(ASM_CACHE_GAC | ASM_CACHE_ROOT, buf, &cch) == E_INVALIDARG);
    CHECK(wcscmp(buf, L"untouched") == 0);
    CHECK(pGetCachePath((ASM_CACHE_FLAGS)0x1000, buf, &cch) == E_INVALIDARG);

    /* ASM_CACHE_GAC: NULL buffer, short buffer, exact-1, exact fit */
    WCHAR expect[MAX_PATH];
    swprintf(expect, MAX_PATH, L"%ls\\assembly\\GAC", windir);
    DWORD exp_len = (DWORD)wcslen(expect);

    cch = 0;
    CHECK(pGetCachePath(ASM_CACHE_GAC, NULL, &cch) == HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER));
    CHECK(cch == exp_len + 1);

    cch = MAX_PATH;
    CHECK(pGetCachePath(ASM_CACHE_GAC, NULL, &cch) == HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER));
    CHECK(cch == exp_len + 1);

    wcscpy(buf, L"untouched");
    cch = exp_len; /* no room for NUL */
    CHECK(pGetCachePath(ASM_CACHE_GAC, buf, &cch) == HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER));
    CHECK(cch == exp_len + 1);
    CHECK(wcscmp(buf, L"untouched") == 0);

    cch = exp_len + 1; /* exact fit */
    CHECK(pGetCachePath(ASM_CACHE_GAC, buf, &cch) == S_OK);
    CHECK(cch == exp_len + 1);
    CHECK(_wcsicmp(buf, expect) == 0);

    /* Odd-aligned output buffer */
    BYTE raw[MAX_PATH * 2 + 4];
    WCHAR *unaligned_buf = (WCHAR *)(raw + 1);
    cch = MAX_PATH;
    CHECK(pGetCachePath(ASM_CACHE_GAC, unaligned_buf, &cch) == S_OK);
    CHECK(cch == exp_len + 1);
    WCHAR aligned_copy[MAX_PATH];
    memcpy(aligned_copy, unaligned_buf, (exp_len + 1) * sizeof(WCHAR));
    CHECK(_wcsicmp(aligned_copy, expect) == 0);

    /* ASM_CACHE_ROOT */
    swprintf(expect, MAX_PATH, L"%ls\\assembly", windir);
    cch = MAX_PATH;
    CHECK(pGetCachePath(ASM_CACHE_ROOT, buf, &cch) == S_OK);
    CHECK(_wcsicmp(buf, expect) == 0);

    /* ASM_CACHE_ROOT_EX */
    swprintf(expect, MAX_PATH, L"%ls\\Microsoft.NET\\assembly", windir);
    cch = MAX_PATH;
    CHECK(pGetCachePath(ASM_CACHE_ROOT_EX, buf, &cch) == S_OK);
    CHECK(_wcsicmp(buf, expect) == 0);

    /* ASM_CACHE_ZAP */
    cch = MAX_PATH;
    CHECK(pGetCachePath(ASM_CACHE_ZAP, buf, &cch) == S_OK);
    CHECK(wcsstr(buf, L"\\assembly\\NativeImages_") != NULL);
    if (sizeof(void *) == 8) CHECK(wcsstr(buf, L"_64") != NULL);
    else CHECK(wcsstr(buf, L"_32") != NULL);

    /* ASM_CACHE_DOWNLOAD + ClearDownloadCache */
    cch = MAX_PATH;
    CHECK(pGetCachePath(ASM_CACHE_DOWNLOAD, buf, &cch) == S_OK);
    CHECK(wcsstr(buf, L"\\assembly\\dl3") != NULL);

    WCHAR dl_sub[MAX_PATH], dl_file[MAX_PATH];
    swprintf(dl_sub, MAX_PATH, L"%ls\\subtest", buf);
    swprintf(dl_file, MAX_PATH, L"%ls\\cached.bin", dl_sub);
    CHECK(mkdir_recursive_w(dl_sub));
    CHECK(write_dummy_file_w(dl_file, 64));
    CHECK(GetFileAttributesW(dl_file) != INVALID_FILE_ATTRIBUTES);

    CHECK(pClearDownloadCache() == S_OK);
    CHECK(GetFileAttributesW(dl_file) == INVALID_FILE_ATTRIBUTES);
    CHECK(pClearDownloadCache() == S_OK);
}

static void test_assembly_name(void)
{
    IAssemblyName *n = (IAssemblyName *)(uintptr_t)0xdeadbeef;
    WCHAR buf[MAX_PATH];
    DWORD cch, hi, lo;

    /* Invalid CreateAssemblyNameObject arguments leave out pointer untouched */
    CHECK(pCreateAssemblyNameObject(NULL, L"foo", 0, NULL) == E_INVALIDARG);
    CHECK(pCreateAssemblyNameObject(&n, NULL, CANOF_PARSE_DISPLAY_NAME, NULL) == E_INVALIDARG);
    CHECK(n == (IAssemblyName *)(uintptr_t)0xdeadbeef);
    CHECK(pCreateAssemblyNameObject(&n, L"", CANOF_PARSE_DISPLAY_NAME, NULL) == E_INVALIDARG);
    CHECK(n == (IAssemblyName *)(uintptr_t)0xdeadbeef);

    /* Malformed display names */
    static const WCHAR *const bad_names[] = {
        L"foo bar",
        L"foo, PublicKeyToken",
        L"foo, PublicKeyToken=",
        L"foo, PublicKeyToken=1234",
        L"foo, PublicKeyToken=1234567890ghijkl",
        L"foo, Version=1.2.3.4.5",
        L"foo, Version=70000.0.0.0",
        L"foo, Version=abc",
        L"foo, processorArchitecture=bogus",
        L"foo, Version=\"1.0.0.0",
        L"foo, Retargetable=Maybe",
    };
    for (size_t i = 0; i < sizeof(bad_names) / sizeof(bad_names[0]); i++) {
        n = (IAssemblyName *)(uintptr_t)0xdeadbeef;
        CHECK(pCreateAssemblyNameObject(&n, bad_names[i], CANOF_PARSE_DISPLAY_NAME, NULL) == FUSION_E_INVALID_NAME);
        CHECK(n == (IAssemblyName *)(uintptr_t)0xdeadbeef);
    }

    /* Default (NULL name, CANOF_SET_DEFAULT_VALUES) */
    n = NULL;
    CHECK(pCreateAssemblyNameObject(&n, NULL, CANOF_SET_DEFAULT_VALUES, NULL) == S_OK && n != NULL);
    cch = MAX_PATH;
    CHECK(IAssemblyName_GetDisplayName(n, buf, &cch, ASM_DISPLAYF_FULL) == FUSION_E_INVALID_NAME);
    buf[0] = L'Z';
    cch = MAX_PATH;
    CHECK(IAssemblyName_GetName(n, &cch, buf) == S_OK && cch == 0 && buf[0] == L'Z');
    hi = 0x1111; lo = 0x2222;
    CHECK(IAssemblyName_GetVersion(n, &hi, &lo) == FUSION_E_INVALID_NAME && hi == 0 && lo == 0);
    cch = MAX_PATH;
    CHECK(IAssemblyName_GetProperty(n, ASM_NAME_NULL_PUBLIC_KEY_TOKEN, buf, &cch) == S_FALSE && cch == MAX_PATH);
    CHECK(IAssemblyName_GetProperty(n, ASM_NAME_NULL_CUSTOM, buf, &cch) == S_OK && cch == MAX_PATH);
    CHECK(IAssemblyName_GetProperty(n, ASM_NAME_MAX_PARAMS, buf, &cch) == E_INVALIDARG);

    /* QI checks */
    void *qi_out = NULL;
    CHECK(IAssemblyName_QueryInterface(n, &IID_IAssemblyName, NULL) == E_POINTER);
    CHECK(IAssemblyName_QueryInterface(n, &IID_DummyBogus, &qi_out) == E_NOINTERFACE && qi_out == NULL);
    CHECK(IAssemblyName_QueryInterface(n, &IID_IUnknown, &qi_out) == S_OK && qi_out != NULL);
    IUnknown_Release((IUnknown *)qi_out);
    CHECK(IAssemblyName_QueryInterface(n, &IID_IAssemblyName, &qi_out) == S_OK && qi_out == n);
    IAssemblyName_Release((IAssemblyName *)qi_out);
    IAssemblyName_Release(n);

    /* Full display name parsing */
    n = NULL;
    CHECK(pCreateAssemblyNameObject(&n,
          L"MyAsm, Version=1.2.3.4, Culture=en-US, PublicKeyToken=0123456789abcdef, processorArchitecture=AMD64, Custom=deadbeef, Retargetable=Yes, BadProp=42",
          CANOF_PARSE_DISPLAY_NAME, NULL) == S_OK);
    CHECK(n != NULL);

    /* GetName short buffer + exact buffer */
    cch = 3;
    buf[0] = L'X';
    CHECK(IAssemblyName_GetName(n, &cch, buf) == HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER));
    CHECK(cch == 6 && buf[0] == L'X');
    CHECK(IAssemblyName_GetName(n, &cch, buf) == S_OK && wcscmp(buf, L"MyAsm") == 0);
    CHECK(IAssemblyName_GetName(n, NULL, buf) == E_INVALIDARG);

    /* GetVersion */
    CHECK(IAssemblyName_GetVersion(n, &hi, &lo) == S_OK);
    CHECK(hi == 0x00010002 && lo == 0x00030004);
    CHECK(IAssemblyName_GetVersion(n, NULL, &lo) == E_INVALIDARG);

    /* GetProperty checks */
    WORD w = 0;
    DWORD cb = 1; /* short buffer */
    CHECK(IAssemblyName_GetProperty(n, ASM_NAME_MAJOR_VERSION, &w, &cb) == HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER));
    CHECK(cb == sizeof(WORD));
    CHECK(IAssemblyName_GetProperty(n, ASM_NAME_MAJOR_VERSION, &w, &cb) == S_OK && w == 1);
    cb = sizeof(WORD); CHECK(IAssemblyName_GetProperty(n, ASM_NAME_MINOR_VERSION, &w, &cb) == S_OK && w == 2);
    cb = sizeof(WORD); CHECK(IAssemblyName_GetProperty(n, ASM_NAME_BUILD_NUMBER, &w, &cb) == S_OK && w == 3);
    cb = sizeof(WORD); CHECK(IAssemblyName_GetProperty(n, ASM_NAME_REVISION_NUMBER, &w, &cb) == S_OK && w == 4);

    cb = sizeof buf;
    CHECK(IAssemblyName_GetProperty(n, ASM_NAME_CULTURE, buf, &cb) == S_OK);
    CHECK(wcscmp(buf, L"en-US") == 0 && cb == 12);

    BYTE tok[8] = { 0 };
    const BYTE exp_tok[8] = { 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef };
    cb = sizeof tok;
    CHECK(IAssemblyName_GetProperty(n, ASM_NAME_PUBLIC_KEY_TOKEN, tok, &cb) == S_OK && cb == 8);
    CHECK(memcmp(tok, exp_tok, 8) == 0);

    cb = 0;
    CHECK(IAssemblyName_GetProperty(n, ASM_NAME_NULL_PUBLIC_KEY_TOKEN, NULL, &cb) == S_OK);
    CHECK(IAssemblyName_GetProperty(n, ASM_NAME_NULL_CUSTOM, NULL, &cb) == S_FALSE);

    BYTE cust[4] = { 0 };
    cb = sizeof cust;
    CHECK(IAssemblyName_GetProperty(n, ASM_NAME_CUSTOM, cust, &cb) == S_OK && cb == 4);
    CHECK(cust[0] == 0xde && cust[1] == 0xad && cust[2] == 0xbe && cust[3] == 0xef);

    PEKIND pk = peNone;
    cb = sizeof pk;
    CHECK(IAssemblyName_GetProperty(n, ASM_NAME_ARCHITECTURE, &pk, &cb) == S_OK && pk == peAMD64);

    /* GetDisplayName with selective flags, short buffer, exact fit */
    cch = 10;
    CHECK(IAssemblyName_GetDisplayName(n, buf, &cch, ASM_DISPLAYF_VERSION | ASM_DISPLAYF_CULTURE) ==
          HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER));
    CHECK(cch == (DWORD)wcslen(L"MyAsm, Version=1.2.3.4, Culture=en-US") + 1);
    CHECK(IAssemblyName_GetDisplayName(n, buf, &cch, ASM_DISPLAYF_VERSION | ASM_DISPLAYF_CULTURE) == S_OK);
    CHECK(wcscmp(buf, L"MyAsm, Version=1.2.3.4, Culture=en-US") == 0);

    cch = MAX_PATH;
    CHECK(IAssemblyName_GetDisplayName(n, buf, &cch, ASM_DISPLAYF_FULL) == S_OK);
    CHECK(wcscmp(buf, L"MyAsm, Version=1.2.3.4, Culture=en-US, PublicKeyToken=0123456789abcdef, Retargetable=Yes, processorArchitecture=AMD64") == 0);

    /* Reserved -> E_NOTIMPL */
    CHECK(IAssemblyName_Reserved(n, &IID_IUnknown, NULL, NULL, NULL, 0, NULL, 0, NULL) == E_NOTIMPL);

    /* Clone + SetProperty + Finalize */
    IAssemblyName *clone = NULL;
    CHECK(IAssemblyName_Clone(n, NULL) == E_INVALIDARG);
    CHECK(IAssemblyName_Clone(n, &clone) == S_OK && clone != NULL && clone != n);
    CHECK(IAssemblyName_IsEqual(n, clone, ASM_CMPF_IL_ALL | ASM_CMPF_ARCHITECTURE) == S_OK);

    /* Mutate clone and verify original untouched */
    WORD new_maj = 9;
    CHECK(IAssemblyName_SetProperty(clone, ASM_NAME_MAJOR_VERSION, &new_maj, sizeof new_maj) == S_OK);
    CHECK(IAssemblyName_IsEqual(n, clone, ASM_CMPF_IL_ALL) == S_FALSE);
    CHECK(IAssemblyName_IsEqual(n, clone, ASM_CMPF_IL_NO_VERSION) == S_OK);
    CHECK(IAssemblyName_Finalize(clone) == S_OK);
    CHECK(IAssemblyName_SetProperty(clone, ASM_NAME_MAJOR_VERSION, &new_maj, sizeof new_maj) == E_UNEXPECTED);
    IAssemblyName_Release(clone);

    /* Neutral culture & quoted values & partial version */
    IAssemblyName *n2 = NULL, *n3 = NULL;
    CHECK(pCreateAssemblyNameObject(&n2, L"myasm,version=\"1.2\",culture=\"neutral\"",
                                    CANOF_PARSE_DISPLAY_NAME, NULL) == S_OK);
    CHECK(IAssemblyName_GetVersion(n2, &hi, &lo) == FUSION_E_INVALID_NAME && hi == 0 && lo == 0);
    cch = MAX_PATH;
    CHECK(IAssemblyName_GetDisplayName(n2, buf, &cch, ASM_DISPLAYF_FULL) == S_OK);
    CHECK(wcscmp(buf, L"myasm, Version=1.2, Culture=neutral") == 0);
    cb = sizeof buf;
    CHECK(IAssemblyName_GetProperty(n2, ASM_NAME_CULTURE, buf, &cb) == S_OK && cb == 2 && buf[0] == 0);

    /* IsEqual: culture mismatch (en-US vs neutral), partial match */
    CHECK(IAssemblyName_IsEqual(n, n2, ASM_CMPF_IL_ALL) == S_FALSE);
    CHECK(IAssemblyName_IsEqual(n, n2, ASM_CMPF_NAME | ASM_CMPF_MAJOR_VERSION | ASM_CMPF_MINOR_VERSION) == S_OK);
    CHECK(IAssemblyName_IsEqual(n, NULL, ASM_CMPF_IL_ALL) == S_FALSE);

    CHECK(pCreateAssemblyNameObject(&n3, L"MyAsm", CANOF_PARSE_DISPLAY_NAME, NULL) == S_OK);
    CHECK(IAssemblyName_IsEqual(n3, n, ASM_CMPF_IL_ALL) == S_OK);

    IAssemblyName_Release(n3);
    IAssemblyName_Release(n2);
    IAssemblyName_Release(n);
}

static void test_cache_and_enum(void)
{
    WCHAR windir[MAX_PATH] = { 0 };
    CHECK(GetWindowsDirectoryW(windir, MAX_PATH) > 0);

    /* Set up temporary GAC entries across .NET 2.0 (GAC_MSIL, GAC_32, GAC) and .NET 4.x (Microsoft.NET\assembly\GAC_MSIL) */
    WCHAR d1[MAX_PATH], f1[MAX_PATH];
    WCHAR d2[MAX_PATH], f2[MAX_PATH];
    WCHAR d3[MAX_PATH], f3[MAX_PATH];
    WCHAR d4[MAX_PATH], f4[MAX_PATH];
    swprintf(d1, MAX_PATH, L"%ls\\assembly\\GAC_MSIL\\TitaniaTestA\\1.2.3.4__0123456789abcdef", windir);
    swprintf(f1, MAX_PATH, L"%ls\\TitaniaTestA.dll", d1);
    swprintf(d2, MAX_PATH, L"%ls\\assembly\\GAC_32\\TitaniaTestA\\2.0.0.0_en-US_0123456789abcdef", windir);
    swprintf(f2, MAX_PATH, L"%ls\\TitaniaTestA.dll", d2);
    swprintf(d3, MAX_PATH, L"%ls\\Microsoft.NET\\assembly\\GAC_MSIL\\TitaniaTestV4\\v4.0_4.0.0.0__b77a5c561934e089", windir);
    swprintf(f3, MAX_PATH, L"%ls\\TitaniaTestV4.dll", d3);
    swprintf(d4, MAX_PATH, L"%ls\\assembly\\GAC\\TitaniaTestExe\\1.0.0.0__fedcba9876543210", windir);
    swprintf(f4, MAX_PATH, L"%ls\\TitaniaTestExe.exe", d4);

    CHECK(mkdir_recursive_w(d1) && write_dummy_file_w(f1, 4096));
    CHECK(mkdir_recursive_w(d2) && write_dummy_file_w(f2, 2048));
    CHECK(mkdir_recursive_w(d3) && write_dummy_file_w(f3, 5000));
    CHECK(mkdir_recursive_w(d4) && write_dummy_file_w(f4, 1024));

    /* CreateAssemblyCache */
    IAssemblyCache *cache = NULL;
    CHECK(pCreateAssemblyCache(NULL, 0) == E_INVALIDARG);
    CHECK(pCreateAssemblyCache(&cache, 42) == S_OK && cache != NULL);

    void *qi_out = NULL;
    CHECK(IAssemblyCache_QueryInterface(cache, &IID_IAssemblyCache, &qi_out) == S_OK && qi_out == cache);
    IAssemblyCache_Release((IAssemblyCache *)qi_out);
    CHECK(IAssemblyCache_QueryInterface(cache, &IID_DummyBogus, &qi_out) == E_NOINTERFACE);

    /* QueryAssemblyInfo: error paths */
    ASSEMBLY_INFO info;
    WCHAR pbuf[MAX_PATH];
    memset(&info, 0, sizeof info);
    info.cbAssemblyInfo = sizeof info;
    info.pszCurrentAssemblyPathBuf = pbuf;
    info.cchBuf = MAX_PATH;
    pbuf[0] = 0;

    CHECK(IAssemblyCache_QueryAssemblyInfo(cache, 0, NULL, &info) == E_INVALIDARG);
    CHECK(IAssemblyCache_QueryAssemblyInfo(cache, 0, L"", &info) == E_INVALIDARG);
    CHECK(IAssemblyCache_QueryAssemblyInfo(cache, 0, L"NonExistentAsm", &info) ==
          HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND));
    CHECK(info.dwAssemblyFlags == 0 && info.cchBuf == MAX_PATH && pbuf[0] == 0);
    CHECK(IAssemblyCache_QueryAssemblyInfo(cache, 0, L"TitaniaTestA, PublicKeyToken=nuLl", &info) ==
          FUSION_E_PRIVATE_ASM_DISALLOWED);

    info.cbAssemblyInfo = 1;
    CHECK(IAssemblyCache_QueryAssemblyInfo(cache, 0, L"TitaniaTestA", &info) == E_INVALIDARG);
    info.cbAssemblyInfo = sizeof(ASSEMBLY_INFO) * 2;
    CHECK(IAssemblyCache_QueryAssemblyInfo(cache, 0, L"TitaniaTestA", &info) == E_INVALIDARG);

    /* QueryAssemblyInfo: NULL pAsmInfo */
    CHECK(IAssemblyCache_QueryAssemblyInfo(cache, QUERYASMINFO_FLAG_VALIDATE, L"TitaniaTestA", NULL) == S_OK);
    CHECK(IAssemblyCache_QueryAssemblyInfo(cache, 0, L"MissingAsm", NULL) ==
          HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND));

    /* QueryAssemblyInfo: cbAssemblyInfo == 0 + GETSIZE + exact path */
    memset(&info, 0, sizeof info);
    info.pszCurrentAssemblyPathBuf = pbuf;
    info.cchBuf = MAX_PATH;
    CHECK(IAssemblyCache_QueryAssemblyInfo(cache, QUERYASMINFO_FLAG_GETSIZE,
          L"TitaniaTestA, Version=1.2.3.4, Culture=neutral", &info) == S_OK);
    CHECK(info.cbAssemblyInfo == sizeof(ASSEMBLY_INFO));
    CHECK(info.dwAssemblyFlags == ASSEMBLYINFO_FLAG_INSTALLED);
    CHECK(info.uliAssemblySizeInKB.QuadPart == 4);
    CHECK(_wcsicmp(pbuf, f1) == 0);
    CHECK(info.cchBuf == (ULONG)wcslen(f1) + 1);

    /* QueryAssemblyInfo: .NET 4.x assembly with 5000 bytes -> 5 KB */
    memset(&info, 0, sizeof info);
    info.cbAssemblyInfo = sizeof info;
    info.pszCurrentAssemblyPathBuf = pbuf;
    info.cchBuf = MAX_PATH;
    CHECK(IAssemblyCache_QueryAssemblyInfo(cache, QUERYASMINFO_FLAG_GETSIZE,
          L"TitaniaTestV4, Version=4.0.0.0, PublicKeyToken=b77a5c561934e089", &info) == S_OK);
    CHECK(info.uliAssemblySizeInKB.QuadPart == 5);
    CHECK(_wcsicmp(pbuf, f3) == 0);

    /* QueryAssemblyInfo: short buffer still populates flags, size, cchBuf */
    memset(&info, 0, sizeof info);
    info.cbAssemblyInfo = sizeof info;
    info.pszCurrentAssemblyPathBuf = NULL;
    info.cchBuf = 0;
    CHECK(IAssemblyCache_QueryAssemblyInfo(cache, QUERYASMINFO_FLAG_GETSIZE, L"TitaniaTestV4", &info) ==
          HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER));
    CHECK(info.dwAssemblyFlags == ASSEMBLYINFO_FLAG_INSTALLED);
    CHECK(info.uliAssemblySizeInKB.QuadPart == 5);
    CHECK(info.cchBuf == (ULONG)wcslen(f3) + 1);

    /* QueryAssemblyInfo: culture filter + .exe assembly */
    memset(&info, 0, sizeof info);
    info.cbAssemblyInfo = sizeof info;
    info.pszCurrentAssemblyPathBuf = pbuf;
    info.cchBuf = MAX_PATH;
    CHECK(IAssemblyCache_QueryAssemblyInfo(cache, QUERYASMINFO_FLAG_GETSIZE,
          L"TitaniaTestA, Culture=en-US", &info) == S_OK);
    CHECK(info.uliAssemblySizeInKB.QuadPart == 2);
    CHECK(_wcsicmp(pbuf, f2) == 0);

    memset(&info, 0, sizeof info);
    info.cbAssemblyInfo = sizeof info;
    info.pszCurrentAssemblyPathBuf = pbuf;
    info.cchBuf = MAX_PATH;
    CHECK(IAssemblyCache_QueryAssemblyInfo(cache, QUERYASMINFO_FLAG_GETSIZE, L"TitaniaTestExe", &info) == S_OK);
    CHECK(info.uliAssemblySizeInKB.QuadPart == 1);
    CHECK(_wcsicmp(pbuf, f4) == 0);

    /* Odd-aligned ASSEMBLY_INFO struct */
    BYTE raw_info[sizeof(ASSEMBLY_INFO) + 4];
    ASSEMBLY_INFO *uinfo = (ASSEMBLY_INFO *)(raw_info + 1);
    ASSEMBLY_INFO init_i;
    memset(&init_i, 0, sizeof init_i);
    init_i.cbAssemblyInfo = sizeof(ASSEMBLY_INFO);
    init_i.pszCurrentAssemblyPathBuf = pbuf;
    init_i.cchBuf = MAX_PATH;
    memcpy(uinfo, &init_i, sizeof init_i);
    CHECK(IAssemblyCache_QueryAssemblyInfo(cache, QUERYASMINFO_FLAG_GETSIZE, L"TitaniaTestExe", uinfo) == S_OK);
    memcpy(&init_i, uinfo, sizeof init_i);
    CHECK(init_i.dwAssemblyFlags == ASSEMBLYINFO_FLAG_INSTALLED && init_i.uliAssemblySizeInKB.QuadPart == 1);

    /* CreateAssemblyEnum invalid args */
    IAssemblyEnum *en = (IAssemblyEnum *)(uintptr_t)0xdeadbeef;
    CHECK(pCreateAssemblyEnum(NULL, NULL, NULL, ASM_CACHE_GAC, NULL) == E_INVALIDARG);
    CHECK(pCreateAssemblyEnum(&en, NULL, NULL, 0, NULL) == E_INVALIDARG && en == (IAssemblyEnum *)(uintptr_t)0xdeadbeef);
    CHECK(pCreateAssemblyEnum(&en, NULL, NULL, ASM_CACHE_ROOT, NULL) == E_INVALIDARG &&
          en == (IAssemblyEnum *)(uintptr_t)0xdeadbeef);

    /* CreateAssemblyEnum: full GAC scan */
    en = NULL;
    CHECK(pCreateAssemblyEnum(&en, NULL, NULL, ASM_CACHE_GAC, NULL) == S_OK && en != NULL);
    int found_a = 0, found_v4 = 0, found_exe = 0;
    IAssemblyName *cur = NULL;
    CHECK(IAssemblyEnum_GetNextAssembly(en, NULL, NULL, 0) == E_INVALIDARG);
    CHECK(IAssemblyEnum_GetNextAssembly(en, (void *)1, &cur, 0) == E_INVALIDARG);
    CHECK(IAssemblyEnum_GetNextAssembly(en, NULL, &cur, 1) == E_INVALIDARG);
    while (IAssemblyEnum_GetNextAssembly(en, NULL, &cur, 0) == S_OK) {
        DWORD nc = MAX_PATH;
        WCHAR nm[MAX_PATH] = { 0 };
        CHECK(IAssemblyName_GetName(cur, &nc, nm) == S_OK);
        if (_wcsicmp(nm, L"TitaniaTestA") == 0) found_a++;
        else if (_wcsicmp(nm, L"TitaniaTestV4") == 0) found_v4++;
        else if (_wcsicmp(nm, L"TitaniaTestExe") == 0) found_exe++;
        IAssemblyName_Release(cur);
    }
    CHECK(found_a == 2 && found_v4 == 1 && found_exe == 1);

    /* Reset & Clone */
    CHECK(IAssemblyEnum_Reset(en) == S_OK);
    CHECK(IAssemblyEnum_GetNextAssembly(en, NULL, &cur, 0) == S_OK);
    IAssemblyName_Release(cur);
    IAssemblyEnum *en_clone = NULL;
    CHECK(IAssemblyEnum_Clone(en, NULL) == E_INVALIDARG);
    CHECK(IAssemblyEnum_Clone(en, &en_clone) == S_OK && en_clone != NULL);
    int rem_orig = 0, rem_clone = 0;
    while (IAssemblyEnum_GetNextAssembly(en, NULL, &cur, 0) == S_OK) { rem_orig++; IAssemblyName_Release(cur); }
    while (IAssemblyEnum_GetNextAssembly(en_clone, NULL, &cur, 0) == S_OK) { rem_clone++; IAssemblyName_Release(cur); }
    CHECK(rem_orig >= 3 && rem_orig == rem_clone);
    IAssemblyEnum_Release(en_clone);
    IAssemblyEnum_Release(en);

    /* Partial filter: by name + processorArchitecture */
    IAssemblyName *flt = NULL;
    CHECK(pCreateAssemblyNameObject(&flt, L"TitaniaTestA, processorArchitecture=x86",
                                    CANOF_PARSE_DISPLAY_NAME, NULL) == S_OK);
    en = NULL;
    CHECK(pCreateAssemblyEnum(&en, NULL, flt, ASM_CACHE_GAC, NULL) == S_OK);
    int cnt = 0;
    while (IAssemblyEnum_GetNextAssembly(en, NULL, &cur, 0) == S_OK) {
        DWORD hi = 0, lo = 0;
        CHECK(IAssemblyName_GetVersion(cur, &hi, &lo) == S_OK);
        CHECK(hi == 0x00020000 && lo == 0x00000000);
        cnt++;
        IAssemblyName_Release(cur);
    }
    CHECK(cnt == 1);
    IAssemblyEnum_Release(en);
    IAssemblyName_Release(flt);

    /* CreateAssemblyCacheItem & CreateAssemblyScavenger */
    IAssemblyCacheItem *item = NULL;
    CHECK(IAssemblyCache_CreateAssemblyCacheItem(cache, 0, NULL, NULL, NULL) == E_INVALIDARG);
    CHECK(IAssemblyCache_CreateAssemblyCacheItem(cache, 0, NULL, &item, NULL) == S_OK && item != NULL);
    CHECK(IAssemblyCacheItem_AbortItem(item) == S_OK);
    CHECK(IAssemblyCacheItem_Commit(item, 0, NULL) == E_NOTIMPL);
    IAssemblyCacheItem_Release(item);

    IUnknown *scav = NULL;
    CHECK(IAssemblyCache_CreateAssemblyScavenger(cache, NULL) == E_INVALIDARG);
    CHECK(IAssemblyCache_CreateAssemblyScavenger(cache, &scav) == E_NOTIMPL && scav == NULL);

    /* InstallAssembly + CreateInstallReferenceEnum + UninstallAssembly */
    CHECK(IAssemblyCache_InstallAssembly(cache, 0, NULL, NULL) == E_INVALIDARG);
    CHECK(IAssemblyCache_InstallAssembly(cache, 0, L"", NULL) == E_INVALIDARG);
    CHECK(IAssemblyCache_InstallAssembly(cache, 0, L"badfile.txt", NULL) == HRESULT_FROM_WIN32(ERROR_INVALID_NAME));
    CHECK(IAssemblyCache_InstallAssembly(cache, 0, L"no_such_asm.dll", NULL) == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND));

    WCHAR tmpdir[MAX_PATH] = { 0 };
    GetTempPathW(MAX_PATH, tmpdir);
    WCHAR bad_dll[MAX_PATH], good_dll[MAX_PATH];
    swprintf(bad_dll, MAX_PATH, L"%lsTitaniaBad.dll", tmpdir);
    swprintf(good_dll, MAX_PATH, L"%lsTitaniaInstAsm.dll", tmpdir);
    CHECK(write_dummy_file_w(bad_dll, 128));
    CHECK(IAssemblyCache_InstallAssembly(cache, 0, bad_dll, NULL) == COR_E_ASSEMBLYEXPECTED);
    DeleteFileW(bad_dll);

    CHECK(write_minimal_clr_assembly(good_dll));
    FUSION_INSTALL_REFERENCE bad_ref = { 0 };
    bad_ref.cbSize = 12;
    CHECK(IAssemblyCache_InstallAssembly(cache, 0, good_dll, &bad_ref) == E_INVALIDARG);

    FUSION_INSTALL_REFERENCE ref;
    memset(&ref, 0, sizeof ref);
    ref.cbSize = sizeof ref;
    ref.guidScheme = FUSION_REFCOUNT_OPAQUE_STRING_GUID_test;
    ref.szIdentifier = L"TitaniaTestRef";
    ref.szNonCannonicalData = L"Test Description";
    CHECK(IAssemblyCache_InstallAssembly(cache, IASSEMBLYCACHE_INSTALL_FLAG_FORCE_REFRESH, good_dll, &ref) == S_OK);
    DeleteFileW(good_dll);

    /* Verify installed assembly via QueryAssemblyInfo */
    memset(&info, 0, sizeof info);
    info.cbAssemblyInfo = sizeof info;
    info.pszCurrentAssemblyPathBuf = pbuf;
    info.cchBuf = MAX_PATH;
    CHECK(IAssemblyCache_QueryAssemblyInfo(cache, QUERYASMINFO_FLAG_GETSIZE,
          L"TitaniaInstAsm, Version=3.4.5.6", &info) == S_OK);
    CHECK(info.dwAssemblyFlags == ASSEMBLYINFO_FLAG_INSTALLED);
    CHECK(info.uliAssemblySizeInKB.QuadPart == 2);
    CHECK(wcsstr(pbuf, L"\\assembly\\GAC_MSIL\\TitaniaInstAsm\\3.4.5.6__") != NULL);

    /* CreateInstallReferenceEnum */
    IAssemblyName *inst_name = NULL;
    CHECK(pCreateAssemblyNameObject(&inst_name, L"TitaniaInstAsm", CANOF_PARSE_DISPLAY_NAME, NULL) == S_OK);
    IInstallReferenceEnum *ref_enum = NULL;
    CHECK(pCreateInstallReferenceEnum(NULL, inst_name, 0, NULL) == E_INVALIDARG);
    CHECK(pCreateInstallReferenceEnum(&ref_enum, NULL, 0, NULL) == E_INVALIDARG);
    CHECK(pCreateInstallReferenceEnum(&ref_enum, inst_name, 1, NULL) == E_INVALIDARG);
    CHECK(pCreateInstallReferenceEnum(&ref_enum, inst_name, 0, NULL) == S_OK && ref_enum != NULL);

    IInstallReferenceEnumFull *ref_enum_full = (IInstallReferenceEnumFull *)ref_enum;
    IInstallReferenceItemFull *ref_item = NULL;
    CHECK(ref_enum_full->lpVtbl->GetNextInstallReferenceItem(ref_enum_full, &ref_item, 0, NULL) == S_OK && ref_item != NULL);
    LPFUSION_INSTALL_REFERENCE got_ref = NULL;
    CHECK(ref_item->lpVtbl->GetReference(ref_item, &got_ref, 0, NULL) == S_OK && got_ref != NULL);
    CHECK(got_ref->cbSize == sizeof(FUSION_INSTALL_REFERENCE));
    CHECK(IsEqualGUID(&got_ref->guidScheme, &FUSION_REFCOUNT_OPAQUE_STRING_GUID_test));
    CHECK(got_ref->szIdentifier && wcscmp(got_ref->szIdentifier, L"TitaniaTestRef") == 0);
    ref_item->lpVtbl->Release(ref_item);

    ref_item = (IInstallReferenceItemFull *)(uintptr_t)0xdeadbeef;
    CHECK(ref_enum_full->lpVtbl->GetNextInstallReferenceItem(ref_enum_full, &ref_item, 0, NULL) ==
          HRESULT_FROM_WIN32(ERROR_NO_MORE_ITEMS));
    CHECK(ref_item == NULL);
    IInstallReferenceEnum_Release(ref_enum);

    /* UninstallAssembly with wrong ref -> REFERENCE_NOT_FOUND, then right ref -> UNINSTALLED */
    FUSION_INSTALL_REFERENCE wrong_ref = ref;
    wrong_ref.szIdentifier = L"OtherRef";
    ULONG disp = 0;
    CHECK(IAssemblyCache_UninstallAssembly(cache, 0, L"TitaniaInstAsm", &wrong_ref, &disp) == S_FALSE);
    CHECK(disp == IASSEMBLYCACHE_UNINSTALL_DISPOSITION_REFERENCE_NOT_FOUND);

    disp = 0;
    CHECK(IAssemblyCache_UninstallAssembly(cache, 0, L"TitaniaInstAsm", &ref, &disp) == S_OK);
    CHECK(disp == IASSEMBLYCACHE_UNINSTALL_DISPOSITION_UNINSTALLED);
    CHECK(IAssemblyCache_UninstallAssembly(cache, 0, L"TitaniaInstAsm", NULL, &disp) == S_FALSE);
    CHECK(disp == IASSEMBLYCACHE_UNINSTALL_DISPOSITION_ALREADY_UNINSTALLED);
    CHECK(IAssemblyCache_QueryAssemblyInfo(cache, 0, L"TitaniaInstAsm", NULL) ==
          HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND));

    /* CreateApplicationContext */
    IApplicationContextTest *ctx = NULL;
    CHECK(pCreateApplicationContext(inst_name, NULL) == E_INVALIDARG);
    CHECK(pCreateApplicationContext(inst_name, (void **)&ctx) == S_OK && ctx != NULL);
    IAssemblyName *got_ctx_name = NULL;
    CHECK(ctx->lpVtbl->GetContextNameObject(ctx, &got_ctx_name) == S_OK && got_ctx_name == inst_name);
    IAssemblyName_Release(got_ctx_name);
    const WCHAR *app_base = L"C:\\AppDir";
    DWORD ab_bytes = (DWORD)((wcslen(app_base) + 1) * sizeof(WCHAR));
    CHECK(ctx->lpVtbl->Set(ctx, L"APPBASE", (void *)app_base, ab_bytes, 0) == S_OK);
    DWORD got_cb = 2;
    CHECK(ctx->lpVtbl->Get(ctx, L"appbase", pbuf, &got_cb, 0) == HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER));
    CHECK(got_cb == ab_bytes);
    CHECK(ctx->lpVtbl->Get(ctx, L"appbase", pbuf, &got_cb, 0) == S_OK && wcscmp(pbuf, app_base) == 0);
    DWORD app_cch = MAX_PATH;
    CHECK(ctx->lpVtbl->GetAppCacheDirectory(ctx, pbuf, &app_cch) == S_OK && wcsstr(pbuf, L"\\assembly\\dl3") != NULL);
    CHECK(ctx->lpVtbl->PrefetchAppConfigFile(ctx) == S_OK);
    ctx->lpVtbl->Release(ctx);
    IAssemblyName_Release(inst_name);

    /* Clean up temporary GAC files via UninstallAssembly */
    CHECK(IAssemblyCache_UninstallAssembly(cache, 0, L"TitaniaTestA, Version=1.2.3.4", NULL, &disp) == S_OK);
    CHECK(IAssemblyCache_UninstallAssembly(cache, 0, L"TitaniaTestA, Version=2.0.0.0", NULL, &disp) == S_OK);
    CHECK(IAssemblyCache_UninstallAssembly(cache, 0, L"TitaniaTestV4", NULL, &disp) == S_OK);
    CHECK(IAssemblyCache_UninstallAssembly(cache, 0, L"TitaniaTestExe", NULL, &disp) == S_OK);
    IAssemblyCache_Release(cache);
}

int main(void)
{
    HMODULE hfusion = LoadLibraryA("fusion.dll");
    CHECK(hfusion != NULL);
    if (!hfusion) return 1;

    pInitializeFusion          = (void *)GetProcAddress(hfusion, "InitializeFusion");
    pClearDownloadCache        = (void *)GetProcAddress(hfusion, "ClearDownloadCache");
    pCopyPDBs                  = (void *)GetProcAddress(hfusion, "CopyPDBs");
    pGetCachePath              = (void *)GetProcAddress(hfusion, "GetCachePath");
    pCreateAssemblyNameObject  = (void *)GetProcAddress(hfusion, "CreateAssemblyNameObject");
    pCreateAssemblyCache       = (void *)GetProcAddress(hfusion, "CreateAssemblyCache");
    pCreateAssemblyEnum        = (void *)GetProcAddress(hfusion, "CreateAssemblyEnum");
    pCreateInstallReferenceEnum= (void *)GetProcAddress(hfusion, "CreateInstallReferenceEnum");
    pCreateApplicationContext  = (void *)GetProcAddress(hfusion, "CreateApplicationContext");

    CHECK(pInitializeFusion && pClearDownloadCache && pCopyPDBs && pGetCachePath &&
          pCreateAssemblyNameObject && pCreateAssemblyCache && pCreateAssemblyEnum &&
          pCreateInstallReferenceEnum && pCreateApplicationContext);
    if (fail) return 1;

    test_core_and_get_cache_path();
    test_assembly_name();
    test_cache_and_enum();

    FreeLibrary(hfusion);
    if (fail) {
        fprintf(stderr, "FUSION FAILED (%d failures)\n", fail);
        return 1;
    }
    printf("FUSION OK\n");
    return 0;
}
