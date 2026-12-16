/* fusion.dll: GetCachePath, ClearDownloadCache, InitializeFusion, CopyPDBs,
 * CreateApplicationContext, CreateInstallReferenceEnum, CreateAssemblyNameObject
 * (IAssemblyName), CreateAssemblyCache (IAssemblyCache / IAssemblyCacheItem),
 * and CreateAssemblyEnum (IAssemblyEnum); the constant answers Windows' .NET 4 gives for
 * CreateHistoryReader, GetHistoryFileDirectory, LookupHistoryAssembly, InstallCustomModule and
 * NukeDownloadedCache. */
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
static HRESULT (WINAPI *pCompareAssemblyIdentity)(LPCWSTR, BOOL, LPCWSTR, BOOL, BOOL *, AssemblyComparisonResult *);
static HRESULT (WINAPI *pGetAssemblyIdentityFromFile)(LPCWSTR, REFIID, IUnknown **);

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

typedef struct ClrAsmSpec {
    const char *asm_name;
    const char *culture;       /* NULL or "" for neutral */
    WORD ver[4];
    const char *clr_ver;       /* e.g. "v2.0.50727" or "v4.0.30319" */
    WORD rt_maj;
    WORD rt_min;
    BOOL is_pe64;
    BOOL signed_pk;
    const char *external_file; /* optional File table (0x26) entry */
    BOOL use_uncompressed;     /* #- stream with FieldPtr(0x03), ENCMap(0x1F), heap_sizes | 0x40 */
    BOOL add_bss_section;      /* prepend zero-SizeOfRawData .bss section */
    DWORD pad_extra_bytes;     /* optional trailing padding to test file size changes */
} ClrAsmSpec;

/* Build a configurable PE32/PE32+ CLR assembly DLL for InstallAssembly & parser regression tests. */
static BOOL write_custom_clr_assembly(const WCHAR *path, const ClrAsmSpec *spec)
{
    DWORD total_sz = 4096 + spec->pad_extra_bytes;
    BYTE *img = (BYTE *)calloc(1, total_sz);
    if (!img) return FALSE;

    /* DOS header */
    img[0] = 'M'; img[1] = 'Z';
    *(DWORD *)(img + 60) = 0x80;

    /* NT headers at 0x80 */
    BYTE *nt = img + 0x80;
    nt[0] = 'P'; nt[1] = 'E'; nt[2] = 0; nt[3] = 0;
    WORD opt_sz = spec->is_pe64 ? 0xF0 : 0xE0;
    WORD nsec = spec->add_bss_section ? 2 : 1;
    *(WORD *)(nt + 4)  = spec->is_pe64 ? 0x8664 : 0x014c;
    *(WORD *)(nt + 6)  = nsec;
    *(WORD *)(nt + 20) = opt_sz;
    *(WORD *)(nt + 22) = spec->is_pe64 ? 0x2022 : 0x2102;

    BYTE *opt = nt + 24;
    *(WORD *)(opt + 0) = spec->is_pe64 ? 0x020b : 0x010b;
    *(DWORD *)(opt + 32) = 0x1000;
    *(DWORD *)(opt + 36) = 0x200;
    *(DWORD *)(opt + 56) = 0x4000;
    *(DWORD *)(opt + 60) = 0x200;
    DWORD dd_off = spec->is_pe64 ? 112 : 96;
    DWORD num_rva_off = spec->is_pe64 ? 108 : 92;
    *(DWORD *)(opt + num_rva_off) = 16;

    DWORD text_va = spec->add_bss_section ? 0x2000 : 0x1000;
    /* DataDirectory[14] = CLR header at text_va */
    *(DWORD *)(opt + dd_off + 14 * 8)     = text_va;
    *(DWORD *)(opt + dd_off + 14 * 8 + 4) = 72;

    BYTE *sec = opt + opt_sz;
    if (spec->add_bss_section) {
        /* Unbacked .bss section at RVA 0x1000 (SizeOfRawData=0, PointerToRawData=0) */
        memcpy(sec, ".bss\0\0\0\0", 8);
        *(DWORD *)(sec + 8)  = 0x1000;
        *(DWORD *)(sec + 12) = 0x1000;
        *(DWORD *)(sec + 16) = 0;
        *(DWORD *)(sec + 20) = 0;
        sec += 40;
    }
    memcpy(sec, ".text\0\0\0", 8);
    *(DWORD *)(sec + 8)  = 0xC00;
    *(DWORD *)(sec + 12) = text_va;
    *(DWORD *)(sec + 16) = 0xC00;
    *(DWORD *)(sec + 20) = 0x200;

    /* CLR header at file offset 0x200 (RVA text_va) */
    BYTE *clr = img + 0x200;
    *(DWORD *)(clr + 0)  = 72;
    *(WORD *)(clr + 4)   = spec->rt_maj;
    *(WORD *)(clr + 6)   = spec->rt_min;
    *(DWORD *)(clr + 8)  = text_va + 0x50; /* MetaData RVA */
    *(DWORD *)(clr + 12) = 0x800;          /* MetaData Size */
    *(DWORD *)(clr + 16) = spec->is_pe64 ? 0 : 1; /* ILONLY for MSIL PE32 */

    /* BSJB Metadata root at file offset 0x250 */
    BYTE *md = img + 0x250;
    *(DWORD *)(md + 0)  = 0x424A5342u;
    *(WORD *)(md + 4)   = 1;
    *(WORD *)(md + 6)   = 1;
    const char *cver = spec->clr_ver ? spec->clr_ver : "v2.0.50727";
    DWORD vlen = (DWORD)((strlen(cver) + 1 + 3) & ~3u);
    *(DWORD *)(md + 12) = vlen;
    memcpy(md + 16, cver, strlen(cver));
    *(WORD *)(md + 16 + vlen)     = 0;
    *(WORD *)(md + 16 + vlen + 2) = 3;

    BYTE *sh = md + 16 + vlen + 4;
    const char *tbl_name = spec->use_uncompressed ? "#-" : "#~";
    *(DWORD *)(sh + 0) = 0x100; *(DWORD *)(sh + 4) = 0x200;
    memcpy(sh + 8, tbl_name, 3);
    sh += 12;
    *(DWORD *)(sh + 0) = 0x300; *(DWORD *)(sh + 4) = 0x200;
    memcpy(sh + 8, "#Strings", 9);
    sh += 20;
    *(DWORD *)(sh + 0) = 0x500; *(DWORD *)(sh + 4) = 0x100;
    memcpy(sh + 8, "#Blob", 6);

    /* Strings heap at md + 0x300 */
    BYTE *strs = md + 0x300;
    DWORD s_cur = 1;
    WORD name_idx = (WORD)s_cur;
    size_t nlen = strlen(spec->asm_name);
    memcpy(strs + s_cur, spec->asm_name, nlen + 1);
    s_cur += (DWORD)(nlen + 1);

    WORD cult_idx = 0;
    if (spec->culture && spec->culture[0]) {
        cult_idx = (WORD)s_cur;
        size_t clen = strlen(spec->culture);
        memcpy(strs + s_cur, spec->culture, clen + 1);
        s_cur += (DWORD)(clen + 1);
    }

    WORD ext_idx = 0;
    if (spec->external_file && spec->external_file[0]) {
        ext_idx = (WORD)s_cur;
        size_t elen = strlen(spec->external_file);
        memcpy(strs + s_cur, spec->external_file, elen + 1);
        s_cur += (DWORD)(elen + 1);
    }

    /* Blob heap at md + 0x500 */
    BYTE *blob = md + 0x500;
    WORD pk_idx = 0;
    if (spec->signed_pk) {
        pk_idx = 1;
        blob[1] = 16;
        for (int i = 0; i < 16; i++) blob[2 + i] = (BYTE)(i + 1);
    }

    /* #~ or #- stream at md + 0x100 */
    BYTE *tbl = md + 0x100;
    *(BYTE *)(tbl + 4) = 2;
    *(BYTE *)(tbl + 5) = 0;
    *(BYTE *)(tbl + 6) = spec->use_uncompressed ? 0x40 : 0x00;

    uint64_t mask = (1ULL << 0x20);
    if (spec->external_file && spec->external_file[0]) mask |= (1ULL << 0x26);
    if (spec->use_uncompressed) mask |= (1ULL << 0x03) | (1ULL << 0x1F); /* FieldPtr & ENCMap */
    memcpy(tbl + 8, &mask, 8);

    BYTE *p = tbl + 24;
    if (spec->use_uncompressed) {
        *(DWORD *)p = 1; p += 4; /* FieldPtr rows = 1 */
        *(DWORD *)p = 1; p += 4; /* ENCMap rows = 1 */
    }
    *(DWORD *)p = 1; p += 4;     /* Assembly rows = 1 */
    if (spec->external_file && spec->external_file[0]) {
        *(DWORD *)p = 1; p += 4; /* File rows = 1 */
    }
    if (spec->use_uncompressed) {
        *(DWORD *)p = 0x12345678u; p += 4; /* 4-byte ExtraData (heap_sizes & 0x40) */
        *(WORD *)p = 1; p += 2;            /* FieldPtr row (2 bytes) */
        *(DWORD *)p = 0x02000001u; p += 4; /* ENCMap row (4 bytes) */
    }

    /* Assembly row (22 bytes) */
    *(DWORD *)(p + 0)  = 0x8004;
    *(WORD *)(p + 4)   = spec->ver[0];
    *(WORD *)(p + 6)   = spec->ver[1];
    *(WORD *)(p + 8)   = spec->ver[2];
    *(WORD *)(p + 10)  = spec->ver[3];
    *(DWORD *)(p + 12) = 0;
    *(WORD *)(p + 16)  = pk_idx;
    *(WORD *)(p + 18)  = name_idx;
    *(WORD *)(p + 20)  = cult_idx;
    p += 22;

    if (spec->external_file && spec->external_file[0]) {
        /* File row (8 bytes: Flags(4) + Name(2) + HashValue(2)) */
        *(DWORD *)(p + 0) = 0;
        *(WORD *)(p + 4)  = ext_idx;
        *(WORD *)(p + 6)  = 0;
    }

    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) { free(img); return FALSE; }
    DWORD written = 0;
    BOOL ok = WriteFile(h, img, total_sz, &written, NULL) && written == total_sz;
    CloseHandle(h);
    free(img);
    return ok;
}

/* Build a minimal valid PE32/MSIL strong-named assembly DLL for InstallAssembly tests.
 * Assembly name: "TitaniaInstAsm", Version=3.4.5.6, Culture="", PublicKey = 16 bytes (0x01..0x10). */
static BOOL write_minimal_clr_assembly(const WCHAR *path)
{
    ClrAsmSpec s;
    memset(&s, 0, sizeof s);
    s.asm_name = "TitaniaInstAsm";
    s.ver[0] = 3; s.ver[1] = 4; s.ver[2] = 5; s.ver[3] = 6;
    s.clr_ver = "v2.0.50727";
    s.rt_maj = 2; s.rt_min = 5;
    s.signed_pk = TRUE;
    return write_custom_clr_assembly(path, &s);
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
    /* L2: empty non-NULL string rejected even when dwFlags == 0 */
    CHECK(pCreateAssemblyNameObject(&n, L"", 0, NULL) == E_INVALIDARG);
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
        L"foo/bar",
        L"foo\\bar",
        L"C:foo",
        L"foo=bar",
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

    /* H3: ASM_NAME_NULL_PUBLIC_KEY / ASM_NAME_NULL_PUBLIC_KEY_TOKEN return S_FALSE when a real key/token is set */
    cb = 0;
    CHECK(IAssemblyName_GetProperty(n, ASM_NAME_NULL_PUBLIC_KEY_TOKEN, NULL, &cb) == S_FALSE);
    CHECK(IAssemblyName_GetProperty(n, ASM_NAME_NULL_PUBLIC_KEY, NULL, &cb) == S_FALSE);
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
    /* L1: GetDisplayName(..., 0) returns canonical display name (strips BadProp=42 and normalizes) */
    cch = MAX_PATH;
    CHECK(IAssemblyName_GetDisplayName(n, buf, &cch, 0) == S_OK);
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
    cch = MAX_PATH;
    CHECK(IAssemblyName_GetDisplayName(n2, buf, &cch, 0) == S_OK);
    CHECK(wcscmp(buf, L"myasm, Version=1.2, Culture=neutral") == 0);
    cb = sizeof buf;
    CHECK(IAssemblyName_GetProperty(n2, ASM_NAME_CULTURE, buf, &cb) == S_OK && cb == 2 && buf[0] == 0);

    /* IsEqual: culture mismatch (en-US vs neutral), partial match, L2 asymmetric wildcarding */
    CHECK(IAssemblyName_IsEqual(n, n2, ASM_CMPF_IL_ALL) == S_FALSE);
    CHECK(IAssemblyName_IsEqual(n, n2, ASM_CMPF_NAME | ASM_CMPF_MAJOR_VERSION | ASM_CMPF_MINOR_VERSION) == S_OK);
    CHECK(IAssemblyName_IsEqual(n, NULL, ASM_CMPF_IL_ALL) == S_FALSE);

    CHECK(pCreateAssemblyNameObject(&n3, L"MyAsm", CANOF_PARSE_DISPLAY_NAME, NULL) == S_OK);
    CHECK(IAssemblyName_IsEqual(n3, n, ASM_CMPF_IL_ALL) == S_OK);
    /* L2: full->IsEqual(partial, VERSION/IL_ALL) must be S_FALSE */
    CHECK(IAssemblyName_IsEqual(n, n3, ASM_CMPF_VERSION) == S_FALSE);
    CHECK(IAssemblyName_IsEqual(n, n3, ASM_CMPF_IL_ALL) == S_FALSE);

    /* H3: PublicKeyToken=null & PublicKey=null round-trip via display name and SetProperty */
    IAssemblyName *nnull = NULL;
    CHECK(pCreateAssemblyNameObject(&nnull, L"NullTokAsm, PublicKeyToken=null, PublicKey=null",
                                    CANOF_PARSE_DISPLAY_NAME, NULL) == S_OK && nnull != NULL);
    cb = 0;
    CHECK(IAssemblyName_GetProperty(nnull, ASM_NAME_NULL_PUBLIC_KEY_TOKEN, NULL, &cb) == S_OK);
    CHECK(IAssemblyName_GetProperty(nnull, ASM_NAME_NULL_PUBLIC_KEY, NULL, &cb) == S_OK);
    cb = sizeof tok;
    CHECK(IAssemblyName_GetProperty(nnull, ASM_NAME_PUBLIC_KEY_TOKEN, tok, &cb) == S_OK && cb == 0);
    CHECK(IAssemblyName_SetProperty(nnull, ASM_NAME_PUBLIC_KEY_TOKEN, (void *)exp_tok, 8) == S_OK);
    cb = 0;
    CHECK(IAssemblyName_GetProperty(nnull, ASM_NAME_NULL_PUBLIC_KEY_TOKEN, NULL, &cb) == S_FALSE);
    CHECK(IAssemblyName_SetProperty(nnull, ASM_NAME_NULL_PUBLIC_KEY_TOKEN, NULL, 0) == S_OK);
    CHECK(IAssemblyName_GetProperty(nnull, ASM_NAME_NULL_PUBLIC_KEY_TOKEN, NULL, &cb) == S_OK);
    IAssemblyName_Release(nnull);

    /* L5: trimmed bare name & single-quoted simple name */
    IAssemblyName *ntrim = NULL;
    CHECK(pCreateAssemblyNameObject(&ntrim, L"  TrimAsm  ", CANOF_PARSE_DISPLAY_NAME, NULL) == S_OK && ntrim != NULL);
    cch = MAX_PATH;
    CHECK(IAssemblyName_GetName(ntrim, &cch, buf) == S_OK && wcscmp(buf, L"TrimAsm") == 0);
    IAssemblyName_Release(ntrim);
    CHECK(pCreateAssemblyNameObject(&ntrim, L"'SingleQuoted'", CANOF_PARSE_DISPLAY_NAME, NULL) == S_OK && ntrim != NULL);
    cch = MAX_PATH;
    CHECK(IAssemblyName_GetName(ntrim, &cch, buf) == S_OK && wcscmp(buf, L"SingleQuoted") == 0);
    IAssemblyName_Release(ntrim);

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
    /* L4: combined cache flags rejected */
    CHECK(pCreateAssemblyEnum(&en, NULL, NULL, ASM_CACHE_GAC | ASM_CACHE_ZAP, NULL) == E_INVALIDARG &&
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

    /* M5: returned IAssemblyName items are finalized & isolated across Reset() / Clone() */
    CHECK(IAssemblyEnum_Reset(en) == S_OK);
    IAssemblyName *first1 = NULL, *first2 = NULL;
    CHECK(IAssemblyEnum_GetNextAssembly(en, NULL, &first1, 0) == S_OK && first1 != NULL);
    WORD bad_maj = 99;
    CHECK(IAssemblyName_SetProperty(first1, ASM_NAME_MAJOR_VERSION, &bad_maj, sizeof bad_maj) == E_UNEXPECTED);
    IAssemblyEnum *en_clone = NULL;
    CHECK(IAssemblyEnum_Clone(en, NULL) == E_INVALIDARG);
    CHECK(IAssemblyEnum_Clone(en, &en_clone) == S_OK && en_clone != NULL);
    CHECK(IAssemblyEnum_Reset(en) == S_OK);
    CHECK(IAssemblyEnum_GetNextAssembly(en, NULL, &first2, 0) == S_OK && first2 != NULL && first2 != first1);
    CHECK(IAssemblyName_IsEqual(first1, first2, ASM_CMPF_IL_ALL) == S_OK);
    IAssemblyName_Release(first1);
    IAssemblyName_Release(first2);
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
    CHECK(info.uliAssemblySizeInKB.QuadPart == 4);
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
    /* L3: missing key returns HRESULT_FROM_WIN32(ERROR_NOT_FOUND) */
    got_cb = sizeof pbuf;
    CHECK(ctx->lpVtbl->Get(ctx, L"NO_SUCH_KEY", pbuf, &got_cb, 0) == HRESULT_FROM_WIN32(ERROR_NOT_FOUND));
    CHECK(got_cb == 0);
    /* GetDynamicDirectory + SetContextNameObject */
    DWORD dyn_cch = MAX_PATH;
    CHECK(ctx->lpVtbl->GetDynamicDirectory(ctx, pbuf, &dyn_cch) == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND));
    const WCHAR *dyn_base = L"C:\\DynBase";
    CHECK(ctx->lpVtbl->Set(ctx, L"DYNAMIC_BASE", (void *)dyn_base, (DWORD)((wcslen(dyn_base) + 1) * sizeof(WCHAR)), 0) == S_OK);
    dyn_cch = MAX_PATH;
    CHECK(ctx->lpVtbl->GetDynamicDirectory(ctx, pbuf, &dyn_cch) == S_OK && wcscmp(pbuf, dyn_base) == 0);
    CHECK(ctx->lpVtbl->SetContextNameObject(ctx, NULL) == S_OK);
    got_ctx_name = (IAssemblyName *)(uintptr_t)0xdeadbeef;
    CHECK(ctx->lpVtbl->GetContextNameObject(ctx, &got_ctx_name) == S_OK && got_ctx_name == NULL);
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

static int run_child_check_refs(void)
{
    IAssemblyCache *cache = NULL;
    CHECK(pCreateAssemblyCache(&cache, 0) == S_OK && cache != NULL);
    if (!cache) return 1;

    /* M6: verify child process sees Ref A on TitaniaSxs 1.0.0.0 registered by parent */
    IAssemblyName *n1 = NULL;
    CHECK(pCreateAssemblyNameObject(&n1, L"TitaniaSxs, Version=1.0.0.0", CANOF_PARSE_DISPLAY_NAME, NULL) == S_OK);
    IInstallReferenceEnum *re = NULL;
    CHECK(pCreateInstallReferenceEnum(&re, n1, 0, NULL) == S_OK && re != NULL);
    IInstallReferenceEnumFull *ref_full = (IInstallReferenceEnumFull *)re;
    IInstallReferenceItemFull *item = NULL;
    CHECK(ref_full->lpVtbl->GetNextInstallReferenceItem(ref_full, &item, 0, NULL) == S_OK && item != NULL);
    LPFUSION_INSTALL_REFERENCE got = NULL;
    CHECK(item->lpVtbl->GetReference(item, &got, 0, NULL) == S_OK && got != NULL);
    CHECK(got->szIdentifier && wcscmp(got->szIdentifier, L"SxsRefA") == 0);
    item->lpVtbl->Release(item);
    CHECK(ref_full->lpVtbl->GetNextInstallReferenceItem(ref_full, &item, 0, NULL) ==
          HRESULT_FROM_WIN32(ERROR_NO_MORE_ITEMS));
    IInstallReferenceEnum_Release(re);
    IAssemblyName_Release(n1);

    /* H2 + M6: child calling UninstallAssembly(..., NULL, &disp) must refuse deletion */
    ULONG disp = 0;
    CHECK(IAssemblyCache_UninstallAssembly(cache, 0, L"TitaniaSxs, Version=1.0.0.0", NULL, &disp) == S_FALSE);
    CHECK(disp == IASSEMBLYCACHE_UNINSTALL_DISPOSITION_HAS_INSTALL_REFERENCES);

    /* H2 + M6: child calling UninstallAssembly with wrong ref must return REFERENCE_NOT_FOUND */
    FUSION_INSTALL_REFERENCE wrong = { 0 };
    wrong.cbSize = sizeof wrong;
    wrong.guidScheme = FUSION_REFCOUNT_OPAQUE_STRING_GUID_test;
    wrong.szIdentifier = L"ChildWrongRef";
    disp = 0;
    CHECK(IAssemblyCache_UninstallAssembly(cache, 0, L"TitaniaSxs, Version=2.0.0.0", &wrong, &disp) == S_FALSE);
    CHECK(disp == IASSEMBLYCACHE_UNINSTALL_DISPOSITION_REFERENCE_NOT_FOUND);

    IAssemblyCache_Release(cache);
    return fail ? 1 : 0;
}

static void test_review_regressions(void)
{
    WCHAR windir[MAX_PATH] = { 0 }, tmpdir[MAX_PATH] = { 0 };
    CHECK(GetWindowsDirectoryW(windir, MAX_PATH) > 0);
    CHECK(GetTempPathW(MAX_PATH, tmpdir) > 0);

    IAssemblyCache *cache = NULL;
    CHECK(pCreateAssemblyCache(&cache, 0) == S_OK && cache != NULL);

    /* L4: unknown dwFlags rejected by QueryAssemblyInfo, UninstallAssembly, InstallAssembly */
    ASSEMBLY_INFO info;
    WCHAR pbuf[MAX_PATH];
    memset(&info, 0, sizeof info);
    info.cbAssemblyInfo = sizeof info;
    info.pszCurrentAssemblyPathBuf = pbuf;
    info.cchBuf = MAX_PATH;
    CHECK(IAssemblyCache_QueryAssemblyInfo(cache, 0x100, L"TitaniaTestA", &info) == E_INVALIDARG);
    ULONG disp = 0;
    CHECK(IAssemblyCache_UninstallAssembly(cache, 1, L"TitaniaTestA", NULL, &disp) == E_INVALIDARG);
    CHECK(IAssemblyCache_InstallAssembly(cache, 0x10, L"C:\\no_such.dll", NULL) == E_INVALIDARG);

    /* H1: path traversal rejection in meta.name, meta.culture, and meta.external_files */
    WCHAR mal_dll[MAX_PATH];
    swprintf(mal_dll, MAX_PATH, L"%lsTitaniaMal.dll", tmpdir);
    ClrAsmSpec spec;

    static const char *const bad_asm_names[] = { "..\\..\\evil", "foo/bar", "..", ".", "bad:name" };
    for (size_t i = 0; i < sizeof(bad_asm_names) / sizeof(bad_asm_names[0]); i++) {
        memset(&spec, 0, sizeof spec);
        spec.asm_name = bad_asm_names[i];
        spec.ver[0] = 1; spec.clr_ver = "v2.0.50727"; spec.rt_maj = 2; spec.rt_min = 5; spec.signed_pk = TRUE;
        CHECK(write_custom_clr_assembly(mal_dll, &spec));
        CHECK(IAssemblyCache_InstallAssembly(cache, 0, mal_dll, NULL) == FUSION_E_INVALID_NAME);
    }

    static const char *const bad_cultures[] = { "..\\evil", "en/US", "en_US" };
    for (size_t i = 0; i < sizeof(bad_cultures) / sizeof(bad_cultures[0]); i++) {
        memset(&spec, 0, sizeof spec);
        spec.asm_name = "TitaniaBadCult";
        spec.culture = bad_cultures[i];
        spec.ver[0] = 1; spec.clr_ver = "v2.0.50727"; spec.rt_maj = 2; spec.rt_min = 5; spec.signed_pk = TRUE;
        CHECK(write_custom_clr_assembly(mal_dll, &spec));
        CHECK(IAssemblyCache_InstallAssembly(cache, 0, mal_dll, NULL) == FUSION_E_INVALID_NAME);
    }

    static const char *const bad_ext_files[] = { "../../../../../../tmp/titania_escape", "sub\\mod.dll", "C:evil.dll", ".." };
    for (size_t i = 0; i < sizeof(bad_ext_files) / sizeof(bad_ext_files[0]); i++) {
        memset(&spec, 0, sizeof spec);
        spec.asm_name = "TitaniaBadExt";
        spec.external_file = bad_ext_files[i];
        spec.ver[0] = 1; spec.clr_ver = "v2.0.50727"; spec.rt_maj = 2; spec.rt_min = 5; spec.signed_pk = TRUE;
        CHECK(write_custom_clr_assembly(mal_dll, &spec));
        CHECK(IAssemblyCache_InstallAssembly(cache, 0, mal_dll, NULL) == FUSION_E_INVALID_NAME);
    }
    DeleteFileW(mal_dll);

    /* H2: FUSION_INSTALL_REFERENCE validation (dwFlags, scheme GUID, NULL/empty identifier) */
    WCHAR sxs1_dll[MAX_PATH], sxs2_dll[MAX_PATH];
    swprintf(sxs1_dll, MAX_PATH, L"%lsTitaniaSxs1.dll", tmpdir);
    swprintf(sxs2_dll, MAX_PATH, L"%lsTitaniaSxs2.dll", tmpdir);
    memset(&spec, 0, sizeof spec);
    spec.asm_name = "TitaniaSxs";
    spec.ver[0] = 1; spec.ver[1] = 0; spec.ver[2] = 0; spec.ver[3] = 0;
    spec.clr_ver = "v2.0.50727"; spec.rt_maj = 2; spec.rt_min = 5; spec.signed_pk = TRUE;
    CHECK(write_custom_clr_assembly(sxs1_dll, &spec));
    spec.ver[0] = 2;
    CHECK(write_custom_clr_assembly(sxs2_dll, &spec));

    FUSION_INSTALL_REFERENCE bad_ref;
    memset(&bad_ref, 0, sizeof bad_ref);
    bad_ref.cbSize = sizeof bad_ref;
    bad_ref.dwFlags = 1;
    bad_ref.guidScheme = FUSION_REFCOUNT_OPAQUE_STRING_GUID_test;
    bad_ref.szIdentifier = L"BadFlags";
    CHECK(IAssemblyCache_InstallAssembly(cache, 0, sxs1_dll, &bad_ref) == E_INVALIDARG);

    bad_ref.dwFlags = 0;
    bad_ref.guidScheme = IID_DummyBogus;
    CHECK(IAssemblyCache_InstallAssembly(cache, 0, sxs1_dll, &bad_ref) == E_INVALIDARG);

    bad_ref.guidScheme = FUSION_REFCOUNT_OPAQUE_STRING_GUID_test;
    bad_ref.szIdentifier = NULL;
    CHECK(IAssemblyCache_InstallAssembly(cache, 0, sxs1_dll, &bad_ref) == E_INVALIDARG);
    bad_ref.szIdentifier = L"";
    CHECK(IAssemblyCache_InstallAssembly(cache, 0, sxs1_dll, &bad_ref) == E_INVALIDARG);

    /* H2 + M6: side-by-side multi-version install references + cross-process persistence */
    FUSION_INSTALL_REFERENCE refA = { 0 }, refB = { 0 };
    refA.cbSize = sizeof refA;
    refA.guidScheme = FUSION_REFCOUNT_OPAQUE_STRING_GUID_test;
    refA.szIdentifier = L"SxsRefA";
    refA.szNonCannonicalData = L"Version 1 Ref";
    refB.cbSize = sizeof refB;
    refB.guidScheme = FUSION_REFCOUNT_OPAQUE_STRING_GUID_test;
    refB.szIdentifier = L"SxsRefB";
    refB.szNonCannonicalData = L"Version 2 Ref";

    CHECK(IAssemblyCache_InstallAssembly(cache, IASSEMBLYCACHE_INSTALL_FLAG_FORCE_REFRESH, sxs1_dll, &refA) == S_OK);
    CHECK(IAssemblyCache_InstallAssembly(cache, IASSEMBLYCACHE_INSTALL_FLAG_FORCE_REFRESH, sxs2_dll, &refB) == S_OK);
    DeleteFileW(sxs1_dll);
    DeleteFileW(sxs2_dll);

    /* Spawn child process to verify cross-process reference visibility & uninstall protection (M6 + H2) */
    WCHAR exe_path[MAX_PATH] = { 0 };
    CHECK(GetModuleFileNameW(NULL, exe_path, MAX_PATH) > 0);
    WCHAR cmdline[MAX_PATH + 64];
    swprintf(cmdline, MAX_PATH + 64, L"\"%ls\" --child-check-refs", exe_path);
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si);
    memset(&pi, 0, sizeof pi);
    si.cb = sizeof si;
    CHECK(CreateProcessW(exe_path, cmdline, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi));
    if (pi.hProcess) {
        CHECK(WaitForSingleObject(pi.hProcess, 15000) == WAIT_OBJECT_0);
        DWORD exit_code = 1;
        CHECK(GetExitCodeProcess(pi.hProcess, &exit_code) && exit_code == 0);
        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);
    }

    /* H2: Uninstall v1.0.0.0 with Ref A succeeds without colliding with v2.0.0.0's Ref B */
    disp = 0;
    CHECK(IAssemblyCache_UninstallAssembly(cache, 0, L"TitaniaSxs, Version=1.0.0.0", &refA, &disp) == S_OK);
    CHECK(disp == IASSEMBLYCACHE_UNINSTALL_DISPOSITION_UNINSTALLED);
    CHECK(IAssemblyCache_QueryAssemblyInfo(cache, 0, L"TitaniaSxs, Version=1.0.0.0", NULL) ==
          HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND));
    CHECK(IAssemblyCache_QueryAssemblyInfo(cache, 0, L"TitaniaSxs, Version=2.0.0.0", NULL) == S_OK);

    /* H2: NULL ref refuses to uninstall v2.0.0.0 while Ref B is active */
    disp = 0;
    CHECK(IAssemblyCache_UninstallAssembly(cache, 0, L"TitaniaSxs, Version=2.0.0.0", NULL, &disp) == S_FALSE);
    CHECK(disp == IASSEMBLYCACHE_UNINSTALL_DISPOSITION_HAS_INSTALL_REFERENCES);
    CHECK(IAssemblyCache_QueryAssemblyInfo(cache, 0, L"TitaniaSxs, Version=2.0.0.0", NULL) == S_OK);

    disp = 0;
    CHECK(IAssemblyCache_UninstallAssembly(cache, 0, L"TitaniaSxs, Version=2.0.0.0", &refB, &disp) == S_OK);
    CHECK(disp == IASSEMBLYCACHE_UNINSTALL_DISPOSITION_UNINSTALLED);

    /* H2: Unreferenced assembly + wrong pRefData -> REFERENCE_NOT_FOUND and NOT deleted! */
    WCHAR unref_dll[MAX_PATH];
    swprintf(unref_dll, MAX_PATH, L"%lsTitaniaUnref.dll", tmpdir);
    memset(&spec, 0, sizeof spec);
    spec.asm_name = "TitaniaUnref";
    spec.ver[0] = 1; spec.ver[1] = 2; spec.clr_ver = "v2.0.50727"; spec.rt_maj = 2; spec.rt_min = 5; spec.signed_pk = TRUE;
    CHECK(write_custom_clr_assembly(unref_dll, &spec));
    CHECK(IAssemblyCache_InstallAssembly(cache, IASSEMBLYCACHE_INSTALL_FLAG_FORCE_REFRESH, unref_dll, NULL) == S_OK);
    DeleteFileW(unref_dll);

    disp = 0;
    CHECK(IAssemblyCache_UninstallAssembly(cache, 0, L"TitaniaUnref", &refA, &disp) == S_FALSE);
    CHECK(disp == IASSEMBLYCACHE_UNINSTALL_DISPOSITION_REFERENCE_NOT_FOUND);
    CHECK(IAssemblyCache_QueryAssemblyInfo(cache, 0, L"TitaniaUnref", NULL) == S_OK);
    disp = 0;
    CHECK(IAssemblyCache_UninstallAssembly(cache, 0, L"TitaniaUnref", NULL, &disp) == S_OK);
    CHECK(disp == IASSEMBLYCACHE_UNINSTALL_DISPOSITION_UNINSTALLED);

    /* M1: QueryAssemblyInfo prefers highest version & process-matching arch; UninstallAssembly removes all partial matches */
    WCHAR r1[MAX_PATH], r2[MAX_PATH], r3[MAX_PATH], r4[MAX_PATH];
    WCHAR rf1[MAX_PATH], rf2[MAX_PATH], rf3[MAX_PATH], rf4[MAX_PATH];
    swprintf(r1, MAX_PATH, L"%ls\\assembly\\GAC_MSIL\\TitaniaRank\\1.0.0.0__1122334455667788", windir);
    swprintf(rf1, MAX_PATH, L"%ls\\TitaniaRank.dll", r1);
    swprintf(r2, MAX_PATH, L"%ls\\assembly\\GAC_MSIL\\TitaniaRank\\3.0.0.0__1122334455667788", windir);
    swprintf(rf2, MAX_PATH, L"%ls\\TitaniaRank.dll", r2);
    swprintf(r3, MAX_PATH, L"%ls\\assembly\\GAC_64\\TitaniaRank\\3.0.0.0__1122334455667788", windir);
    swprintf(rf3, MAX_PATH, L"%ls\\TitaniaRank.dll", r3);
    swprintf(r4, MAX_PATH, L"%ls\\assembly\\GAC_32\\TitaniaRank\\3.0.0.0__1122334455667788", windir);
    swprintf(rf4, MAX_PATH, L"%ls\\TitaniaRank.dll", r4);
    CHECK(mkdir_recursive_w(r1) && write_dummy_file_w(rf1, 1024));
    CHECK(mkdir_recursive_w(r2) && write_dummy_file_w(rf2, 1024));
    CHECK(mkdir_recursive_w(r3) && write_dummy_file_w(rf3, 1024));
    CHECK(mkdir_recursive_w(r4) && write_dummy_file_w(rf4, 1024));

    memset(&info, 0, sizeof info);
    info.cbAssemblyInfo = sizeof info; info.pszCurrentAssemblyPathBuf = pbuf; info.cchBuf = MAX_PATH;
    CHECK(IAssemblyCache_QueryAssemblyInfo(cache, 0, L"TitaniaRank", &info) == S_OK);
    if (sizeof(void *) == 8) CHECK(_wcsicmp(pbuf, rf3) == 0);
    else CHECK(_wcsicmp(pbuf, rf4) == 0);

    memset(&info, 0, sizeof info);
    info.cbAssemblyInfo = sizeof info; info.pszCurrentAssemblyPathBuf = pbuf; info.cchBuf = MAX_PATH;
    CHECK(IAssemblyCache_QueryAssemblyInfo(cache, 0, L"TitaniaRank, processorArchitecture=MSIL", &info) == S_OK);
    CHECK(_wcsicmp(pbuf, rf2) == 0);

    disp = 0;
    CHECK(IAssemblyCache_UninstallAssembly(cache, 0, L"TitaniaRank", NULL, &disp) == S_OK);
    CHECK(disp == IASSEMBLYCACHE_UNINSTALL_DISPOSITION_UNINSTALLED);
    CHECK(IAssemblyCache_QueryAssemblyInfo(cache, 0, L"TitaniaRank", NULL) ==
          HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND));

    /* M2: unsigned assembly rejection, renamed input file, dwFlags == 0 no-overwrite vs FORCE_REFRESH,
     * self-reinstall (src == dst), and rollback on missing external file */
    WCHAR unsig_dll[MAX_PATH];
    swprintf(unsig_dll, MAX_PATH, L"%lsTitaniaUnsigned.dll", tmpdir);
    memset(&spec, 0, sizeof spec);
    spec.asm_name = "TitaniaUnsigned";
    spec.ver[0] = 1; spec.clr_ver = "v2.0.50727"; spec.rt_maj = 2; spec.rt_min = 5; spec.signed_pk = FALSE;
    CHECK(write_custom_clr_assembly(unsig_dll, &spec));
    CHECK(IAssemblyCache_InstallAssembly(cache, 0, unsig_dll, NULL) == FUSION_E_PRIVATE_ASM_DISALLOWED);
    DeleteFileW(unsig_dll);

    /* Renamed input: staged_input.dll -> installed as TitaniaRenamed.dll */
    WCHAR staged_dll[MAX_PATH];
    swprintf(staged_dll, MAX_PATH, L"%lsstaged_input.dll", tmpdir);
    memset(&spec, 0, sizeof spec);
    spec.asm_name = "TitaniaRenamed";
    spec.ver[0] = 2; spec.ver[1] = 1; spec.clr_ver = "v2.0.50727"; spec.rt_maj = 2; spec.rt_min = 5; spec.signed_pk = TRUE;
    CHECK(write_custom_clr_assembly(staged_dll, &spec));
    CHECK(IAssemblyCache_InstallAssembly(cache, 0, staged_dll, NULL) == S_OK);

    memset(&info, 0, sizeof info);
    info.cbAssemblyInfo = sizeof info; info.pszCurrentAssemblyPathBuf = pbuf; info.cchBuf = MAX_PATH;
    CHECK(IAssemblyCache_QueryAssemblyInfo(cache, QUERYASMINFO_FLAG_GETSIZE, L"TitaniaRenamed", &info) == S_OK);
    CHECK(info.uliAssemblySizeInKB.QuadPart == 4);
    CHECK(wcsstr(pbuf, L"\\TitaniaRenamed.dll") != NULL);

    /* dwFlags == 0 must NOT overwrite existing installed file with larger version */
    spec.pad_extra_bytes = 4096;
    CHECK(write_custom_clr_assembly(staged_dll, &spec));
    CHECK(IAssemblyCache_InstallAssembly(cache, 0, staged_dll, NULL) == S_OK);
    memset(&info, 0, sizeof info);
    info.cbAssemblyInfo = sizeof info; info.pszCurrentAssemblyPathBuf = pbuf; info.cchBuf = MAX_PATH;
    CHECK(IAssemblyCache_QueryAssemblyInfo(cache, QUERYASMINFO_FLAG_GETSIZE, L"TitaniaRenamed", &info) == S_OK);
    CHECK(info.uliAssemblySizeInKB.QuadPart == 4);

    /* FORCE_REFRESH DOES overwrite */
    CHECK(IAssemblyCache_InstallAssembly(cache, IASSEMBLYCACHE_INSTALL_FLAG_FORCE_REFRESH, staged_dll, NULL) == S_OK);
    DeleteFileW(staged_dll);
    memset(&info, 0, sizeof info);
    info.cbAssemblyInfo = sizeof info; info.pszCurrentAssemblyPathBuf = pbuf; info.cchBuf = MAX_PATH;
    CHECK(IAssemblyCache_QueryAssemblyInfo(cache, QUERYASMINFO_FLAG_GETSIZE, L"TitaniaRenamed", &info) == S_OK);
    CHECK(info.uliAssemblySizeInKB.QuadPart == 8);

    /* Self-reinstall (src == dst): must NOT truncate the installed DLL */
    CHECK(IAssemblyCache_InstallAssembly(cache, IASSEMBLYCACHE_INSTALL_FLAG_FORCE_REFRESH, pbuf, NULL) == S_OK);
    HANDLE hchk = CreateFileW(pbuf, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(hchk != INVALID_HANDLE_VALUE);
    if (hchk != INVALID_HANDLE_VALUE) {
        CHECK(GetFileSize(hchk, NULL) == 8192);
        CloseHandle(hchk);
    }
    CHECK(IAssemblyCache_UninstallAssembly(cache, 0, L"TitaniaRenamed", NULL, &disp) == S_OK);

    /* Rollback on missing external file */
    WCHAR rb_dll[MAX_PATH], ext_mod[MAX_PATH];
    swprintf(rb_dll, MAX_PATH, L"%lsTitaniaRollback.dll", tmpdir);
    swprintf(ext_mod, MAX_PATH, L"%lshelper_mod.netmodule", tmpdir);
    DeleteFileW(ext_mod);
    memset(&spec, 0, sizeof spec);
    spec.asm_name = "TitaniaRollback";
    spec.external_file = "helper_mod.netmodule";
    spec.ver[0] = 1; spec.clr_ver = "v2.0.50727"; spec.rt_maj = 2; spec.rt_min = 5; spec.signed_pk = TRUE;
    CHECK(write_custom_clr_assembly(rb_dll, &spec));
    CHECK(IAssemblyCache_InstallAssembly(cache, 0, rb_dll, NULL) == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND));
    CHECK(IAssemblyCache_QueryAssemblyInfo(cache, 0, L"TitaniaRollback", NULL) ==
          HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND));

    /* Now create the external file -> install succeeds and both files are accounted for */
    CHECK(write_dummy_file_w(ext_mod, 2048));
    CHECK(IAssemblyCache_InstallAssembly(cache, 0, rb_dll, NULL) == S_OK);
    DeleteFileW(rb_dll);
    DeleteFileW(ext_mod);
    memset(&info, 0, sizeof info);
    info.cbAssemblyInfo = sizeof info; info.pszCurrentAssemblyPathBuf = pbuf; info.cchBuf = MAX_PATH;
    CHECK(IAssemblyCache_QueryAssemblyInfo(cache, QUERYASMINFO_FLAG_GETSIZE, L"TitaniaRollback", &info) == S_OK);
    CHECK(info.uliAssemblySizeInKB.QuadPart == 6); /* 4 KB DLL + 2 KB netmodule */
    CHECK(IAssemblyCache_UninstallAssembly(cache, 0, L"TitaniaRollback", NULL, &disp) == S_OK);

    /* M3: #- uncompressed metadata (FieldPtr + ENCMap + heap_sizes & 0x40) + .bss section */
    WCHAR uncomp_dll[MAX_PATH];
    swprintf(uncomp_dll, MAX_PATH, L"%lsTitaniaUncomp.dll", tmpdir);
    memset(&spec, 0, sizeof spec);
    spec.asm_name = "TitaniaUncomp";
    spec.ver[0] = 5; spec.ver[1] = 6; spec.ver[2] = 7; spec.ver[3] = 8;
    spec.clr_ver = "v2.0.50727"; spec.rt_maj = 2; spec.rt_min = 5; spec.signed_pk = TRUE;
    spec.use_uncompressed = TRUE;
    spec.add_bss_section = TRUE;
    CHECK(write_custom_clr_assembly(uncomp_dll, &spec));
    CHECK(IAssemblyCache_InstallAssembly(cache, IASSEMBLYCACHE_INSTALL_FLAG_FORCE_REFRESH, uncomp_dll, NULL) == S_OK);
    CHECK(IAssemblyCache_QueryAssemblyInfo(cache, 0, L"TitaniaUncomp, Version=5.6.7.8", NULL) == S_OK);

    /* L5: GetAssemblyIdentityFromFile on the #-/.bss assembly */
    IUnknown *id_unk = NULL;
    CHECK(pGetAssemblyIdentityFromFile(uncomp_dll, &IID_DummyBogus, &id_unk) == E_NOINTERFACE && id_unk == NULL);
    CHECK(pGetAssemblyIdentityFromFile(uncomp_dll, &IID_IAssemblyName, &id_unk) == S_OK && id_unk != NULL);
    if (id_unk) {
        IAssemblyName *id_name = (IAssemblyName *)id_unk;
        DWORD nc = MAX_PATH, hi = 0, lo = 0;
        CHECK(IAssemblyName_GetName(id_name, &nc, pbuf) == S_OK && wcscmp(pbuf, L"TitaniaUncomp") == 0);
        CHECK(IAssemblyName_GetVersion(id_name, &hi, &lo) == S_OK && hi == 0x00050006 && lo == 0x00070008);
        WORD w = 1;
        CHECK(IAssemblyName_SetProperty(id_name, ASM_NAME_MAJOR_VERSION, &w, sizeof w) == E_UNEXPECTED);
        IAssemblyName_Release(id_name);
    }
    DeleteFileW(uncomp_dll);
    CHECK(IAssemblyCache_UninstallAssembly(cache, 0, L"TitaniaUncomp", NULL, &disp) == S_OK);

    /* M3: .NET 4.x PE32+ (AMD64) with rt 2.0 must route to Microsoft.NET\assembly\GAC_64 (not unscanned GAC) */
    WCHAR v4_dll[MAX_PATH];
    swprintf(v4_dll, MAX_PATH, L"%lsTitaniaV4Pe64.dll", tmpdir);
    memset(&spec, 0, sizeof spec);
    spec.asm_name = "TitaniaV4Pe64";
    spec.ver[0] = 4; spec.ver[1] = 8; spec.ver[2] = 0; spec.ver[3] = 0;
    spec.clr_ver = "v4.0.30319"; spec.rt_maj = 2; spec.rt_min = 0;
    spec.is_pe64 = TRUE; spec.signed_pk = TRUE;
    CHECK(write_custom_clr_assembly(v4_dll, &spec));
    CHECK(IAssemblyCache_InstallAssembly(cache, IASSEMBLYCACHE_INSTALL_FLAG_FORCE_REFRESH, v4_dll, NULL) == S_OK);
    DeleteFileW(v4_dll);
    memset(&info, 0, sizeof info);
    info.cbAssemblyInfo = sizeof info; info.pszCurrentAssemblyPathBuf = pbuf; info.cchBuf = MAX_PATH;
    CHECK(IAssemblyCache_QueryAssemblyInfo(cache, 0, L"TitaniaV4Pe64, Version=4.8.0.0", &info) == S_OK);
    CHECK(wcsstr(pbuf, L"\\Microsoft.NET\\assembly\\GAC_64\\TitaniaV4Pe64\\v4.0_4.8.0.0__") != NULL);
    CHECK(IAssemblyCache_UninstallAssembly(cache, 0, L"TitaniaV4Pe64", NULL, &disp) == S_OK);

    /* L5 / R2: CompareAssemblyIdentity (directional unification & optional pResult) */
    BOOL eq = FALSE;
    AssemblyComparisonResult acr = ACR_Unknown;
    CHECK(pCompareAssemblyIdentity(NULL, FALSE, L"Foo", FALSE, &eq, &acr) == E_INVALIDARG);
    CHECK(pCompareAssemblyIdentity(
        L"Foo, Version=1.0.0.0, Culture=neutral, PublicKeyToken=0123456789abcdef", FALSE,
        L"foo, Version=1.0.0.0, Culture=neutral, PublicKeyToken=0123456789ABCDEF", FALSE,
        &eq, &acr) == S_OK && eq == TRUE && acr == ACR_EquivalentFullMatch);
    CHECK(pCompareAssemblyIdentity(
        L"Foo, Version=1.0.0.0, Culture=neutral, PublicKeyToken=0123456789abcdef", FALSE,
        L"Foo, Version=2.0.0.0, Culture=neutral, PublicKeyToken=0123456789abcdef", FALSE,
        &eq, &acr) == S_OK && eq == FALSE && acr == ACR_NonEquivalentVersion);
    /* fUnified1 unifies versions <= ver1: 1.0 (unified) vs 2.0 -> NOT equivalent */
    CHECK(pCompareAssemblyIdentity(
        L"Foo, Version=1.0.0.0, Culture=neutral, PublicKeyToken=0123456789abcdef", TRUE,
        L"Foo, Version=2.0.0.0, Culture=neutral, PublicKeyToken=0123456789abcdef", FALSE,
        &eq, &acr) == S_OK && eq == FALSE && acr == ACR_NonEquivalentVersion);
    /* 2.0 (unified) vs 1.0 -> equivalent unified */
    CHECK(pCompareAssemblyIdentity(
        L"Foo, Version=2.0.0.0, Culture=neutral, PublicKeyToken=0123456789abcdef", TRUE,
        L"Foo, Version=1.0.0.0, Culture=neutral, PublicKeyToken=0123456789abcdef", FALSE,
        &eq, &acr) == S_OK && eq == TRUE && acr == ACR_EquivalentUnified);
    /* fUnified2 unifies versions <= ver2: 1.0 vs 2.0 (unified) -> equivalent unified */
    CHECK(pCompareAssemblyIdentity(
        L"Foo, Version=1.0.0.0, Culture=neutral, PublicKeyToken=0123456789abcdef", FALSE,
        L"Foo, Version=2.0.0.0, Culture=neutral, PublicKeyToken=0123456789abcdef", TRUE,
        &eq, &acr) == S_OK && eq == TRUE && acr == ACR_EquivalentUnified);
    /* 2.0 vs 1.0 (unified) -> NOT equivalent */
    CHECK(pCompareAssemblyIdentity(
        L"Foo, Version=2.0.0.0, Culture=neutral, PublicKeyToken=0123456789abcdef", FALSE,
        L"Foo, Version=1.0.0.0, Culture=neutral, PublicKeyToken=0123456789abcdef", TRUE,
        &eq, &acr) == S_OK && eq == FALSE && acr == ACR_NonEquivalentVersion);
    /* Optional pResult == NULL is valid on Windows */
    eq = FALSE;
    CHECK(pCompareAssemblyIdentity(
        L"Foo, Version=2.0.0.0, Culture=neutral, PublicKeyToken=0123456789abcdef", TRUE,
        L"Foo, Version=1.0.0.0, Culture=neutral, PublicKeyToken=0123456789abcdef", FALSE,
        &eq, NULL) == S_OK && eq == TRUE);
    eq = TRUE;
    CHECK(pCompareAssemblyIdentity(
        L"Foo, Version=1.0.0.0, Culture=neutral, PublicKeyToken=0123456789abcdef", TRUE,
        L"Foo, Version=2.0.0.0, Culture=neutral, PublicKeyToken=0123456789abcdef", FALSE,
        &eq, NULL) == S_OK && eq == FALSE);
    CHECK(pCompareAssemblyIdentity(
        L"Foo, Version=1.0.0.0", FALSE,
        L"Bar, Version=1.0.0.0", FALSE,
        &eq, &acr) == S_OK && eq == FALSE && acr == ACR_NonEquivalent);

    /* M4: GetCachePath(ASM_CACHE_ZAP) while mscoree.dll is loaded (refcounted GetModuleHandleExA) */
    HMODULE hmscoree = LoadLibraryA("mscoree.dll");
    if (hmscoree) {
        DWORD zcch = MAX_PATH;
        CHECK(pGetCachePath(ASM_CACHE_ZAP, pbuf, &zcch) == S_OK);
        CHECK(wcsstr(pbuf, L"\\assembly\\NativeImages_") != NULL);
        FreeLibrary(hmscoree);
    }

    IAssemblyCache_Release(cache);
}

/* Windows 11 26100's clr.dll (.NET 4.8.1): the history trio is E_NOTIMPL without reading an argument (outputs
 * untouched), InstallCustomModule a no-op S_OK, NukeDownloadedCache is ClearDownloadCache. Called through stdcall
 * pointers with Windows' parameter counts, so a wrong i386 stack cleanup shows up here. */
static void test_net4_constant_exports(HMODULE h, const WCHAR *dl_dir)
{
    HRESULT (WINAPI *pCreateHistoryReader)(LPCWSTR, void **) = (void *)GetProcAddress(h, "CreateHistoryReader");
    HRESULT (WINAPI *pGetHistoryFileDirectory)(LPWSTR, DWORD *) = (void *)GetProcAddress(h, "GetHistoryFileDirectory");
    HRESULT (WINAPI *pLookupHistoryAssembly)(LPCWSTR, FILETIME *, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, void **) =
        (void *)GetProcAddress(h, "LookupHistoryAssembly");
    HRESULT (WINAPI *pInstallCustomModule)(IAssemblyName *, LPCWSTR) = (void *)GetProcAddress(h, "InstallCustomModule");
    HRESULT (WINAPI *pNukeDownloadedCache)(void) = (void *)GetProcAddress(h, "NukeDownloadedCache");
    CHECK(pCreateHistoryReader && pGetHistoryFileDirectory && pLookupHistoryAssembly && pInstallCustomModule &&
          pNukeDownloadedCache);
    if (!pCreateHistoryReader || !pGetHistoryFileDirectory || !pLookupHistoryAssembly || !pInstallCustomModule ||
        !pNukeDownloadedCache) return;

    /* .NET 2.0's InstallCustomAssembly is gone from Windows 11 26100's fusion.dll */
    SetLastError(0xdeadbeef);
    CHECK(GetProcAddress(h, "InstallCustomAssembly") == NULL);
    CHECK(GetLastError() == ERROR_PROC_NOT_FOUND);

    void *sentinel = (void *)(uintptr_t)0x5a5a5a5a;
    void *out = sentinel;
    CHECK(pCreateHistoryReader(NULL, NULL) == E_NOTIMPL);
    CHECK(pCreateHistoryReader(L"C:\\nosuch\\app.exe.ini", &out) == E_NOTIMPL);
    CHECK(out == sentinel);
    CHECK(pCreateHistoryReader((LPCWSTR)(uintptr_t)1, (void **)(uintptr_t)1) == E_NOTIMPL);   /* never dereferenced */

    WCHAR dir[MAX_PATH] = L"untouched";
    DWORD cch = MAX_PATH;
    CHECK(pGetHistoryFileDirectory(NULL, NULL) == E_NOTIMPL);
    CHECK(pGetHistoryFileDirectory(dir, &cch) == E_NOTIMPL);
    CHECK(cch == MAX_PATH && wcscmp(dir, L"untouched") == 0);
    cch = 0;
    CHECK(pGetHistoryFileDirectory(NULL, &cch) == E_NOTIMPL);
    CHECK(cch == 0);

    FILETIME ft = { 1, 2 };
    out = sentinel;
    CHECK(pLookupHistoryAssembly(NULL, NULL, NULL, NULL, NULL, NULL, NULL) == E_NOTIMPL);
    CHECK(pLookupHistoryAssembly(L"C:\\app.exe", &ft, L"System", L"b77a5c561934e089", L"neutral", L"2.0.0.0", &out)
          == E_NOTIMPL);
    CHECK(out == sentinel && ft.dwLowDateTime == 1 && ft.dwHighDateTime == 2);

    CHECK(pInstallCustomModule(NULL, NULL) == S_OK);
    IAssemblyName *name = NULL;
    static const WCHAR disp[] = L"TitaniaNoSuchCustomModule, Version=1.2.3.4, Culture=neutral, PublicKeyToken=0123456789abcdef";
    CHECK(pCreateAssemblyNameObject(&name, disp, CANOF_PARSE_DISPLAY_NAME, NULL) == S_OK);
    if (name) {
        CHECK(pInstallCustomModule(name, L"C:\\nosuch\\module.dll") == S_OK);
        /* a no-op: nothing lands in the GAC */
        IAssemblyCache *cache = NULL;
        CHECK(pCreateAssemblyCache(&cache, 0) == S_OK);
        if (cache) {
            ASSEMBLY_INFO info = { sizeof(info) };
            CHECK(FAILED(IAssemblyCache_QueryAssemblyInfo(cache, 0, disp, &info)));
            IAssemblyCache_Release(cache);
        }
        IAssemblyName_Release(name);
    }

    WCHAR sub[MAX_PATH], file[MAX_PATH];
    swprintf(sub, MAX_PATH, L"%ls\\nuketest", dl_dir);
    swprintf(file, MAX_PATH, L"%ls\\cached.bin", sub);
    CHECK(mkdir_recursive_w(sub));
    CHECK(write_dummy_file_w(file, 32));
    CHECK(pNukeDownloadedCache() == S_OK);
    CHECK(GetFileAttributesW(file) == INVALID_FILE_ATTRIBUTES);
    CHECK(pNukeDownloadedCache() == S_OK);   /* an empty cache too */
}

int main(int argc, char **argv)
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
    pCompareAssemblyIdentity   = (void *)GetProcAddress(hfusion, "CompareAssemblyIdentity");
    pGetAssemblyIdentityFromFile = (void *)GetProcAddress(hfusion, "GetAssemblyIdentityFromFile");

    CHECK(pInitializeFusion && pClearDownloadCache && pCopyPDBs && pGetCachePath &&
          pCreateAssemblyNameObject && pCreateAssemblyCache && pCreateAssemblyEnum &&
          pCreateInstallReferenceEnum && pCreateApplicationContext &&
          pCompareAssemblyIdentity && pGetAssemblyIdentityFromFile);
    if (fail) return 1;

    if (argc > 1 && strcmp(argv[1], "--child-check-refs") == 0) {
        int rc = run_child_check_refs();
        FreeLibrary(hfusion);
        return rc;
    }

    test_core_and_get_cache_path();
    test_assembly_name();
    test_cache_and_enum();
    test_review_regressions();
    {
        WCHAR dl[MAX_PATH];
        DWORD cch = MAX_PATH;
        CHECK(pGetCachePath(ASM_CACHE_DOWNLOAD, dl, &cch) == S_OK);
        test_net4_constant_exports(hfusion, dl);
    }

    FreeLibrary(hfusion);
    if (fail) {
        fprintf(stderr, "FUSION FAILED (%d failures)\n", fail);
        return 1;
    }
    printf("FUSION OK\n");
    return 0;
}
