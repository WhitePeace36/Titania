/*
 * tests/p2_diag_441.c: End-to-end Win32 verification for Topic 441 P2-3 exports:
 *   faultrep, wimgapi, sxs, mstask, mspatcha, pdh (Vb*), rstrtmgr (RmReserveHeap),
 *   dbghelp (42 exports), imagehlp (6 exports), msi (44 exports).
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: ", __FILE__, __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, " (gle=%lu)\n", (unsigned long)GetLastError()); \
        g_fail++; \
    } \
} while (0)

static uint32_t test_crc32(uint32_t crc, const uint8_t *buf, size_t len)
{
    uint32_t c = ~crc;
    for (size_t i = 0; i < len; i++) {
        c ^= buf[i];
        for (int k = 0; k < 8; k++) c = (c & 1) ? (0xEDB88320u ^ (c >> 1)) : (c >> 1);
    }
    return ~c;
}

/* Compute 4-byte fixup appended to buf[0..len-1] so CRC32(buf || fixup) == 0 */
static uint32_t crc32_zero_fixup(const uint8_t *buf, size_t len)
{
    uint32_t target = 0xFFFFFFFFu; /* ~0 */
    uint32_t c = ~test_crc32(0, buf, len);
    /* Find 4 bytes x such that processing x transforms c into target.
     * Step backward 32 bits through CRC32 polynomial 0xEDB88320. */
    uint32_t cur = target;
    uint32_t x = 0;
    for (int i = 0; i < 32; i++) {
        if (cur & 0x80000000u) {
            cur = ((cur ^ 0xEDB88320u) << 1) | 1u;
            x |= (1u << (31 - i));
        } else {
            cur <<= 1;
        }
    }
    /* Wait: easier exact linear algebra over GF(2): undo 32 bit shifts */
    cur = target;
    for (int i = 0; i < 32; i++) {
        if (cur & 0x80000000u) cur = ((cur ^ 0xEDB88320u) << 1) | 1u;
        else cur <<= 1;
    }
    return c ^ cur;
}

static size_t append_uvli(uint8_t *p, uint64_t v)
{
    size_t n = 0;
    while (v >= 0x80u) {
        p[n++] = (uint8_t)(v & 0x7Fu);
        v >>= 7;
    }
    p[n++] = (uint8_t)(v | 0x80u);
    return n;
}

static size_t append_svli(uint8_t *p, int64_t v)
{
    int neg = (v < 0);
    uint64_t u = neg ? (uint64_t)(-v) : (uint64_t)v;
    uint8_t b0 = (uint8_t)((u & 0x3Fu) | (neg ? 0x40u : 0u));
    u >>= 6;
    if (u == 0) { p[0] = (uint8_t)(b0 | 0x80u); return 1; }
    p[0] = b0;
    return 1 + append_uvli(p + 1, u);
}

/* Build a valid PA19 patch transforming old_data -> new_data using an uncompressed LZX block. valid false: the form this test
 * had first, without the chunk's length and its E8 translation bit, with the size difference the wrong way round and another
 * checksum */
static size_t build_pa19_patch(uint8_t *out, const uint8_t *old_data, size_t old_len,
                               const uint8_t *new_data, size_t new_len, bool valid)
{
    uint8_t lzx[1024];
    memset(lzx, 0, sizeof lzx);
    /* Uncompressed LZX block header: 3 bits type (3 = 011), 24 bits length (big-endian in bitstream).
     * LZX reads 16-bit LE words MSB-first:
     * Word 0: bits [15..13]=011 (type=3), bits [12..0]=len[23..11]
     * Word 1: bits [15..5]=len[10..0], bits [4..0]=0 (alignment padding to 16-bit boundary)
     * Wait: 3 + 24 = 27 bits -> consumes 2 16-bit words (32 bits)!
     * Word 0: (3 << 13) | ((new_len >> 11) & 0x1FFF)
     * Word 1: (new_len & 0x7FF) << 5 */
    uint16_t w0 = (uint16_t)((3u << 13) | ((new_len >> 11) & 0x1FFFu));
    uint16_t w1 = (uint16_t)((new_len & 0x7FFu) << 5);
    size_t lp = 0;
    if (valid) {   /* the chunk's length in bytes, then a 0 bit (no E8 translation) in front of the block header */
        uint32_t bits = ((uint32_t)w0 << 16 | w1) >> 1;
        w0 = (uint16_t)(bits >> 16); w1 = (uint16_t)bits;
        size_t chunk = 4 + 12 + new_len + (new_len & 1);
        lzx[lp++] = (uint8_t)chunk; lzx[lp++] = (uint8_t)(chunk >> 8);
    }
    lzx[lp++] = (uint8_t)(w0 & 0xFF); lzx[lp++] = (uint8_t)(w0 >> 8);
    lzx[lp++] = (uint8_t)(w1 & 0xFF); lzx[lp++] = (uint8_t)(w1 >> 8);
    /* R0=1, R1=1, R2=1 (12 bytes LE) */
    uint32_t r[3] = { 1, 1, 1 };
    memcpy(lzx + lp, r, 12); lp += 12;
    memcpy(lzx + lp, new_data, new_len); lp += new_len;
    if (new_len & 1) lzx[lp++] = 0;

    size_t pos = 0;
    memcpy(out + pos, "PA19", 4); pos += 4;
    /* options: USE_LZX_A (1) | NO_REBASE (0x40000) | NO_TIMESTAMP (0x800000) (valid: and 0x400000, as Wine's patch) */
    uint32_t opts = 0x00000001u | 0x00040000u | 0x00800000u | (valid ? 0x00400000u : 0);
    memcpy(out + pos, &opts, 4); pos += 4;
    uint32_t ts = valid ? 0x5CBAA5C5u : 1700000000u;
    memcpy(out + pos, &ts, 4); pos += 4;
    pos += append_uvli(out + pos, new_len);
    uint32_t new_crc = test_crc32(0, new_data, new_len);
    memcpy(out + pos, &new_crc, 4); pos += 4;
    out[pos++] = 1; /* 1 input file */
    pos += append_svli(out + pos, valid ? (int64_t)old_len - (int64_t)new_len : (int64_t)new_len - (int64_t)old_len);
    uint32_t old_crc = test_crc32(0, old_data, old_len);
    memcpy(out + pos, &old_crc, 4); pos += 4;
    out[pos++] = 0; /* 0 ignore ranges */
    out[pos++] = 0; /* 0 retain ranges */
    pos += append_uvli(out + pos, 0); /* unknown_count = 0 */
    pos += append_uvli(out + pos, lp); /* lzxd_input_size */
    memcpy(out + pos, lzx, lp); pos += lp;
    uint32_t fix = valid ? ~test_crc32(0, out, pos) : crc32_zero_fixup(out, pos);   /* the whole patch gives ~0; at first: 0 */
    memcpy(out + pos, &fix, 4); pos += 4;
    return pos;
}

static int g_patch_cb_calls = 0;
static BOOL CALLBACK patch_progress_cb(PVOID ctx, ULONG cur, ULONG maxp)
{
    (void)ctx;
    if (cur <= maxp) g_patch_cb_calls++;
    return TRUE;
}

/* ---- 1. faultrep.dll ---- */
static void test_faultrep(void)
{
    HMODULE h = LoadLibraryA("faultrep.dll");
    CHECK(h != NULL, "LoadLibrary(faultrep.dll)");
    if (!h) return;
    typedef BOOL (WINAPI *addw_t)(LPCWSTR);
    typedef BOOL (WINAPI *adda_t)(LPCSTR);
    typedef DWORD (WINAPI *rep_t)(LPEXCEPTION_POINTERS, DWORD);
    addw_t pAddW = (addw_t)GetProcAddress(h, "AddERExcludedApplicationW");
    adda_t pAddA = (adda_t)GetProcAddress(h, "AddERExcludedApplicationA");
    rep_t  pRep  = (rep_t)GetProcAddress(h, "ReportFault");
    CHECK(pAddW && pAddA && pRep, "faultrep exports missing");

    CHECK(!pAddW(NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "AddERExcludedApplicationW(NULL)");
    CHECK(!pAddW(L"C:\\dir\\") && GetLastError() == ERROR_INVALID_PARAMETER, "AddERExcludedApplicationW(trailing slash)");
    CHECK(pAddW(L"C:\\Apps\\test_441_w.exe"), "AddERExcludedApplicationW(valid)");
    CHECK(pAddA("C:\\Apps\\test_441_a.exe"), "AddERExcludedApplicationA(valid)");

    HKEY hk = NULL;
    CHECK(RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"Software\\Microsoft\\PCHealth\\ErrorReporting\\ExclusionList", 0, KEY_READ, &hk) == 0,
          "ExclusionList registry key created");
    if (hk) {
        DWORD v = 0, sz = sizeof(v);
        CHECK(RegQueryValueExW(hk, L"test_441_w.exe", NULL, NULL, (BYTE *)&v, &sz) == 0 && v == 1, "test_441_w.exe == 1");
        v = 0; sz = sizeof(v);
        CHECK(RegQueryValueExW(hk, L"test_441_a.exe", NULL, NULL, (BYTE *)&v, &sz) == 0 && v == 1, "test_441_a.exe == 1");
        RegCloseKey(hk);
    }
    CHECK(pRep(NULL, 0) == 0, "ReportFault(NULL, 0) == frrvOk");
    FreeLibrary(h);
}

/* ---- 2. wimgapi.dll ---- */
static DWORD CALLBACK wim_msg_cb(DWORD msg, WPARAM wp, LPARAM lp, PVOID ctx)
{
    (void)msg; (void)wp; (void)lp; (void)ctx;
    return 0;
}
static void test_wimgapi(const char *tmp_dir)
{
    HMODULE h = LoadLibraryA("wimgapi.dll");
    CHECK(h != NULL, "LoadLibrary(wimgapi.dll)");
    if (!h) return;
    typedef HANDLE (WINAPI *create_t)(PCWSTR, DWORD, DWORD, DWORD, DWORD, PDWORD);
    typedef BOOL   (WINAPI *close_t)(HANDLE);
    typedef DWORD  (WINAPI *regcb_t)(HANDLE, FARPROC, PVOID);
    typedef BOOL   (WINAPI *unregcb_t)(HANDLE, FARPROC);
    typedef DWORD  (WINAPI *cbcnt_t)(HANDLE);
    typedef BOOL   (WINAPI *mounted_t)(void *, PDWORD);
    typedef DWORD  (WINAPI *imgcnt_t)(HANDLE);
    typedef BOOL   (WINAPI *imginfo_t)(HANDLE, void **, PDWORD);
    typedef BOOL   (WINAPI *settmp_t)(HANDLE, PCWSTR);

    create_t  pCreate  = (create_t)GetProcAddress(h, "WIMCreateFile");
    close_t   pClose   = (close_t)GetProcAddress(h, "WIMCloseHandle");
    regcb_t   pReg     = (regcb_t)GetProcAddress(h, "WIMRegisterMessageCallback");
    unregcb_t pUnreg   = (unregcb_t)GetProcAddress(h, "WIMUnregisterMessageCallback");
    cbcnt_t   pCbCnt   = (cbcnt_t)GetProcAddress(h, "WIMGetMessageCallbackCount");
    mounted_t pMounted = (mounted_t)GetProcAddress(h, "WIMGetMountedImages");
    imgcnt_t  pImgCnt  = (imgcnt_t)GetProcAddress(h, "WIMGetImageCount");
    imginfo_t pImgInfo = (imginfo_t)GetProcAddress(h, "WIMGetImageInformation");
    settmp_t  pSetTmp  = (settmp_t)GetProcAddress(h, "WIMSetTemporaryPath");
    CHECK(pCreate && pClose && pReg && pMounted, "wimgapi exports missing");

    DWORD mlen = 0;
    CHECK(!pMounted(NULL, NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "WIMGetMountedImages(NULL, NULL)");
    CHECK(pMounted(NULL, &mlen) && mlen == 0, "WIMGetMountedImages empty");

    WCHAR wpath[MAX_PATH];
    MultiByteToWideChar(CP_ACP, 0, tmp_dir, -1, wpath, MAX_PATH);
    wcscat(wpath, L"\\test_441.wim");
    DWORD cres = 99;
    HANDLE hw = pCreate(wpath, GENERIC_READ | GENERIC_WRITE, CREATE_ALWAYS, 0, 1, &cres);
    CHECK(hw != NULL && cres == 0, "WIMCreateFile CREATE_ALWAYS");
    if (hw) {
        CHECK(pSetTmp && pSetTmp(hw, L"C:\\Windows\\Temp"), "WIMSetTemporaryPath");
        CHECK(pReg(hw, (FARPROC)wim_msg_cb, (void *)0x1234) == 0, "WIMRegisterMessageCallback");
        CHECK(pCbCnt && pCbCnt(hw) == 1, "WIMGetMessageCallbackCount == 1");
        CHECK(pUnreg && pUnreg(hw, (FARPROC)wim_msg_cb), "WIMUnregisterMessageCallback");
        CHECK(pCbCnt && pCbCnt(hw) == 0, "WIMGetMessageCallbackCount == 0");
        CHECK(pImgCnt && pImgCnt(hw) == 0, "WIMGetImageCount == 0");
        void *xml = NULL; DWORD xml_sz = 0;
        CHECK(pImgInfo && pImgInfo(hw, &xml, &xml_sz) && xml != NULL && xml_sz >= 12, "WIMGetImageInformation");
        if (xml) LocalFree(xml);
        CHECK(pClose(hw), "WIMCloseHandle");
    }
    /* Reopen existing */
    cres = 99;
    hw = pCreate(wpath, GENERIC_READ, OPEN_EXISTING, 0, 0, &cres);
    CHECK(hw != NULL && cres == 1, "WIMCreateFile OPEN_EXISTING");
    if (hw) pClose(hw);

    /* TRUNCATE_EXISTING without GENERIC_WRITE must fail with ERROR_ACCESS_DENIED */
    CHECK(pCreate(wpath, GENERIC_READ, TRUNCATE_EXISTING, 0, 0, NULL) == NULL && GetLastError() == ERROR_ACCESS_DENIED,
          "WIMCreateFile TRUNCATE_EXISTING read-only rejected");

    /* OPEN_ALWAYS with GENERIC_READ on a non-existent file creates & initializes MSWIM header */
    WCHAR oapath[MAX_PATH];
    MultiByteToWideChar(CP_ACP, 0, tmp_dir, -1, oapath, MAX_PATH);
    wcscat(oapath, L"\\open_always_441.wim");
    DeleteFileW(oapath);
    cres = 99;
    hw = pCreate(oapath, GENERIC_READ, OPEN_ALWAYS, 0, 0, &cres);
    CHECK(hw != NULL && cres == 0, "WIMCreateFile OPEN_ALWAYS GENERIC_READ creates new");
    if (hw) pClose(hw);
    cres = 99;
    hw = pCreate(oapath, GENERIC_READ, OPEN_ALWAYS, 0, 0, &cres);
    CHECK(hw != NULL && cres == 1, "WIMCreateFile OPEN_ALWAYS GENERIC_READ reopens existing");
    if (hw) pClose(hw);

    /* Non-WIM file rejected with ERROR_BAD_FORMAT */
    WCHAR badpath[MAX_PATH];
    MultiByteToWideChar(CP_ACP, 0, tmp_dir, -1, badpath, MAX_PATH);
    wcscat(badpath, L"\\bad_441.wim");
    HANDLE hf = CreateFileW(badpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(hf, "NOT_A_WIM_FILE", 14, &wr, NULL);
        CloseHandle(hf);
    }
    CHECK(pCreate(badpath, GENERIC_READ, OPEN_EXISTING, 0, 0, NULL) == NULL && GetLastError() == ERROR_BAD_FORMAT,
          "WIMCreateFile rejects non-WIM");
    FreeLibrary(h);
}

/* ---- 3. sxs.dll ---- */
typedef struct ISxsNameVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *SetProperty)(void *, DWORD, const void *, DWORD);
    HRESULT (WINAPI *GetProperty)(void *, DWORD, void *, DWORD *);
    HRESULT (WINAPI *Finalize)(void *);
    HRESULT (WINAPI *GetDisplayName)(void *, WCHAR *, DWORD *, DWORD);
    HRESULT (WINAPI *Reserved)(void *, const GUID *, void *, void *, const WCHAR *, LONGLONG, void *, DWORD, void **);
    HRESULT (WINAPI *GetName)(void *, DWORD *, WCHAR *);
    HRESULT (WINAPI *GetVersion)(void *, DWORD *, DWORD *);
    HRESULT (WINAPI *IsEqual)(void *, void *, DWORD);
    HRESULT (WINAPI *Clone)(void *, void **);
} ISxsNameVtbl;
typedef struct ISxsName { const ISxsNameVtbl *vtbl; } ISxsName;

typedef struct ISxsCacheVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *UninstallAssembly)(void *, DWORD, const WCHAR *, const void *, ULONG *);
    HRESULT (WINAPI *QueryAssemblyInfo)(void *, DWORD, const WCHAR *, void *);
    HRESULT (WINAPI *CreateAssemblyCacheItem)(void *, DWORD, void *, void **, const WCHAR *);
    HRESULT (WINAPI *CreateAssemblyScavenger)(void *, void **);
    HRESULT (WINAPI *InstallAssembly)(void *, DWORD, const WCHAR *, const void *);
} ISxsCacheVtbl;
typedef struct ISxsCache { const ISxsCacheVtbl *vtbl; } ISxsCache;

static void test_sxs(void)
{
    HMODULE h = LoadLibraryA("sxs.dll");
    CHECK(h != NULL, "LoadLibrary(sxs.dll)");
    if (!h) return;
    typedef HRESULT (WINAPI *cname_t)(ISxsName **, LPCWSTR, DWORD, void *);
    typedef HRESULT (WINAPI *ccache_t)(ISxsCache **, DWORD);
    typedef BOOL    (WINAPI *gen_t)(LPCWSTR, LPWSTR, DWORD *, void *);
    typedef BOOL    (WINAPI *lookup_t)(DWORD, const GUID *, HANDLE, void *, SIZE_T, SIZE_T *);

    cname_t  pName   = (cname_t)GetProcAddress(h, "CreateAssemblyNameObject");
    ccache_t pCache  = (ccache_t)GetProcAddress(h, "CreateAssemblyCache");
    gen_t    pGen    = (gen_t)GetProcAddress(h, "SxspGenerateManifestPathOnAssemblyIdentity");
    lookup_t pLookup = (lookup_t)GetProcAddress(h, "SxsLookupClrGuid");
    CHECK(pName && pCache && pGen && pLookup, "sxs exports missing");

    const WCHAR *id = L"Microsoft.VC90.CRT,processorArchitecture=\"x86\",publicKeyToken=\"1fc8b3b9a1e18e3b\",type=\"win32\",version=\"9.0.30729.6161\"";
    ISxsName *nm = NULL;
    CHECK(pName(&nm, NULL, 1 /* CANOF_PARSE_DISPLAY_NAME */, NULL) == E_INVALIDARG, "CreateAssemblyNameObject(PARSE, NULL) fails");
    /* Windows 10.0.26100: this test's old line 312, both architectures */
    CHECK(pName(&nm, NULL, 2 /* CANOF_SET_DEFAULT_VALUES */, NULL) == E_INVALIDARG && nm == NULL, "CreateAssemblyNameObject(SET_DEFAULT, NULL) fails");
    if (nm) { nm->vtbl->Release(nm); nm = NULL; }
    CHECK(pName(&nm, id, 1 /* CANOF_PARSE_DISPLAY_NAME */, NULL) == S_OK && nm != NULL, "CreateAssemblyNameObject");
    if (nm) {
        WCHAR buf[256] = {}; DWORD cch = 256;
        CHECK(nm->vtbl->GetName(nm, &cch, buf) == S_OK && wcscmp(buf, L"Microsoft.VC90.CRT") == 0, "IAssemblyName::GetName");
        DWORD hi = 0, lo = 0;
        CHECK(nm->vtbl->GetVersion(nm, &hi, &lo) == S_OK && hi == ((9u << 16) | 0u) && lo == ((30729u << 16) | 6161u),
              "IAssemblyName::GetVersion");
        BYTE tok[8] = {}; DWORD tsz = 8;
        CHECK(nm->vtbl->GetProperty(nm, 1 /* PUBLIC_KEY_TOKEN */, tok, &tsz) == S_OK && tsz == 8 && tok[0] == 0x1F && tok[7] == 0x3B,
              "IAssemblyName::GetProperty(token)");
        ISxsName *clone = NULL;
        CHECK(nm->vtbl->Clone(nm, (void **)&clone) == S_OK && clone != NULL, "IAssemblyName::Clone");
        if (clone) {
            CHECK(nm->vtbl->IsEqual(nm, clone, 0) == S_OK, "IAssemblyName::IsEqual");
            clone->vtbl->Release(clone);
        }
        nm->vtbl->Release(nm);
    }
    /* Unknown attribute fails with ERROR_SXS_INVALID_ASSEMBLY_IDENTITY_ATTRIBUTE_NAME (14080 = 0x3700) */
    CHECK(pName(&nm, L"Foo,bogusAttr=\"1\"", 1 /* CANOF_PARSE_DISPLAY_NAME */, NULL) == (HRESULT)0x80073700u, "CreateAssemblyNameObject rejects bogus attr");

    /* SxspGenerateManifestPathOnAssemblyIdentity */
    WCHAR mpath[256] = {};
    DWORD msz = 4;
    CHECK(!pGen(id, mpath, &msz, NULL) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && msz > 40, "SxspGenerateManifestPath small buf");
    msz = 256;
    CHECK(pGen(id, mpath, &msz, NULL) && msz == 256 &&
          wcsstr(mpath, L"x86_microsoft.vc90.crt_1fc8b3b9a1e18e3b_9.0.30729.6161_") != NULL,
          "SxspGenerateManifestPath valid (preserves *size on success)");

    /* CreateAssemblyCache */
    ISxsCache *cache = NULL;
    CHECK(pCache(&cache, 0) == S_OK && cache != NULL, "CreateAssemblyCache");
    if (cache) {
        CHECK(cache->vtbl->QueryAssemblyInfo(cache, 0, L"NoSuch.Assembly.441,version=\"1.0.0.0\"", NULL) == (HRESULT)0x800736FFu,
              "QueryAssemblyInfo missing identity attributes");
        CHECK(cache->vtbl->QueryAssemblyInfo(cache, 0, L"NoSuch.Assembly.441,version=\"1.0.0.0\",type=\"win32\",processorArchitecture=\"x86\"", NULL) == (HRESULT)0x80070490u,
              "QueryAssemblyInfo missing");
        cache->vtbl->Release(cache);
    }

    /* SxsLookupClrGuid */
    GUID g = { 0x11112222, 0x3333, 0x4444, { 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC } };
    SIZE_T req = 0;
    CHECK(!pLookup(0x30000, &g, NULL, NULL, 0, &req) && GetLastError() == ERROR_NOT_FOUND, "SxsLookupClrGuid missing");
    FreeLibrary(h);
}

/* ---- 4. mstask.dll ---- */
typedef struct AT_INFO_T { DWORD_PTR JobTime; DWORD DaysOfMonth; BYTE DaysOfWeek; BYTE Flags; WCHAR *Command; } AT_INFO_T;
typedef struct AT_ENUM_T { DWORD JobId; DWORD_PTR JobTime; DWORD DaysOfMonth; BYTE DaysOfWeek; BYTE Flags; WCHAR *Command; } AT_ENUM_T;
typedef struct AT_ENUM_CONTAINER_T { DWORD EntriesRead; AT_ENUM_T *Buffer; } AT_ENUM_CONTAINER_T;

typedef struct ITaskSchedVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *SetTargetComputer)(void *, LPCWSTR);
    HRESULT (WINAPI *GetTargetComputer)(void *, LPWSTR *);
    HRESULT (WINAPI *Enum)(void *, void **);
    HRESULT (WINAPI *Activate)(void *, LPCWSTR, const GUID *, void **);
    HRESULT (WINAPI *Delete)(void *, LPCWSTR);
    HRESULT (WINAPI *NewWorkItem)(void *, LPCWSTR, const GUID *, const GUID *, void **);
    HRESULT (WINAPI *AddWorkItem)(void *, LPCWSTR, void *);
    HRESULT (WINAPI *IsOfType)(void *, LPCWSTR, const GUID *);
} ITaskSchedVtbl;
typedef struct ITaskSched { const ITaskSchedVtbl *vtbl; } ITaskSched;

typedef struct IClassFacVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *CreateInstance)(void *, void *, const GUID *, void **);
    HRESULT (WINAPI *LockServer)(void *, BOOL);
} IClassFacVtbl;
typedef struct IClassFac { const IClassFacVtbl *vtbl; } IClassFac;

static void test_mstask(void)
{
    HMODULE h = LoadLibraryA("mstask.dll");
    CHECK(h != NULL, "LoadLibrary(mstask.dll)");
    if (!h) return;
    typedef DWORD   (WINAPI *add_t)(LPCWSTR, const AT_INFO_T *, DWORD *);
    typedef DWORD   (WINAPI *del_t)(LPCWSTR, DWORD, DWORD);
    typedef DWORD   (WINAPI *enum_t)(LPCWSTR, AT_ENUM_CONTAINER_T *, DWORD, DWORD *, DWORD *);
    typedef DWORD   (WINAPI *get_t)(LPCWSTR, DWORD, AT_INFO_T **);
    typedef HRESULT (WINAPI *gco_t)(const GUID *, const GUID *, void **);
    typedef HRESULT (WINAPI *cun_t)(void);

    add_t  pAdd  = (add_t)GetProcAddress(h, "NetrJobAdd");
    del_t  pDel  = (del_t)GetProcAddress(h, "NetrJobDel");
    enum_t pEnum = (enum_t)GetProcAddress(h, "NetrJobEnum");
    get_t  pGet  = (get_t)GetProcAddress(h, "NetrJobGetInfo");
    gco_t  pGco  = (gco_t)GetProcAddress(h, "_DllGetClassObject@12");
    cun_t  pCun  = (cun_t)GetProcAddress(h, "_DllCanUnloadNow@0");
    CHECK(pAdd && pDel && pEnum && pGet && pGco && pCun, "mstask exports missing");
    CHECK(GetProcAddress(h, "_NetrJobAdd@12") && GetProcAddress(h, "_NetrJobDel@12") &&
          GetProcAddress(h, "_NetrJobEnum@20") && GetProcAddress(h, "_NetrJobGetInfo@12"), "mstask decorated exports");

    AT_INFO_T info = { 3600000, 1, 0, 1, (WCHAR *)L"notepad.exe" };
    DWORD id1 = 0, id2 = 0;
    CHECK(pAdd(NULL, &info, &id1) == 0 && id1 >= 1, "NetrJobAdd 1");
    info.Command = (WCHAR *)L"cmd.exe /c echo hi";
    CHECK(pAdd(NULL, &info, &id2) == 0 && id2 > id1, "NetrJobAdd 2");

    AT_INFO_T *got = NULL;
    CHECK(pGet(NULL, id1, &got) == 0 && got != NULL && wcscmp(got->Command, L"notepad.exe") == 0, "NetrJobGetInfo");
    if (got) HeapFree(GetProcessHeap(), 0, got);

    AT_ENUM_CONTAINER_T cont = { 0, NULL };
    DWORD total = 0, resume = 0;
    CHECK(pEnum(NULL, &cont, 0xFFFFFFFFu, &total, &resume) == 0 && cont.EntriesRead == 2 && total == 2, "NetrJobEnum");
    if (cont.Buffer) HeapFree(GetProcessHeap(), 0, cont.Buffer);

    CHECK(pDel(NULL, id1, id2) == 0, "NetrJobDel");
    CHECK(pGet(NULL, id1, &got) == 0xEDEu, "NetrJobGetInfo after del == APE_AT_ID_NOT_FOUND");

    /* COM TaskScheduler 1.0 via _DllGetClassObject@12 */
    static const GUID CLSID_CTaskSched = { 0x148BD52A, 0xA2AB, 0x11CE, { 0xB1, 0x1F, 0x00, 0xAA, 0x00, 0x53, 0x05, 0x03 } };
    static const GUID CLSID_CTask      = { 0x148BD520, 0xA2AB, 0x11CE, { 0xB1, 0x1F, 0x00, 0xAA, 0x00, 0x53, 0x05, 0x03 } };
    static const GUID IID_IClassFac    = { 0x00000001, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
    static const GUID IID_ITaskSched   = { 0x148BD527, 0xA2AB, 0x11CE, { 0xB1, 0x1F, 0x00, 0xAA, 0x00, 0x53, 0x05, 0x03 } };
    static const GUID IID_ITask        = { 0x148BD524, 0xA2AB, 0x11CE, { 0xB1, 0x1F, 0x00, 0xAA, 0x00, 0x53, 0x05, 0x03 } };

    IClassFac *cf = NULL;
    CHECK(pGco(&CLSID_CTaskSched, &IID_IClassFac, (void **)&cf) == S_OK && cf != NULL, "mstask DllGetClassObject");
    if (cf) {
        CHECK(pCun() == S_FALSE, "mstask DllCanUnloadNow while alive");
        ITaskSched *ts = NULL;
        CHECK(cf->vtbl->CreateInstance(cf, NULL, &IID_ITaskSched, (void **)&ts) == S_OK && ts != NULL, "CreateInstance ITaskScheduler");
        if (ts) {
            LPWSTR comp = NULL;
            CHECK(ts->vtbl->GetTargetComputer(ts, &comp) == S_OK && comp != NULL, "GetTargetComputer");
            if (comp) CoTaskMemFree(comp);
            void *task = NULL;
            CHECK(ts->vtbl->NewWorkItem(ts, L"Job441", &CLSID_CTask, &IID_ITask, &task) == S_OK && task != NULL, "NewWorkItem");
            if (task) {
                static const GUID IID_IPersistFile_ = { 0x0000010B, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
                typedef struct {
                    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
                    ULONG   (WINAPI *AddRef)(void *);
                    ULONG   (WINAPI *Release)(void *);
                    HRESULT (WINAPI *GetClassID)(void *, GUID *);
                    HRESULT (WINAPI *IsDirty)(void *);
                    HRESULT (WINAPI *Load)(void *, LPCOLESTR, DWORD);
                    HRESULT (WINAPI *Save)(void *, LPCOLESTR, BOOL);
                    HRESULT (WINAPI *SaveCompleted)(void *, LPCOLESTR);
                    HRESULT (WINAPI *GetCurFile)(void *, LPOLESTR *);
                } IPersistFileVtbl_;
                typedef struct { IPersistFileVtbl_ *vtbl; } IPersistFile_;
                IPersistFile_ *pf = NULL;
                CHECK(((IClassFac *)task)->vtbl->QueryInterface(task, &IID_IPersistFile_, (void **)&pf) == S_OK && pf != NULL, "QI IPersistFile");
                if (pf) {
                    CHECK(pf->vtbl->Save(pf, NULL, TRUE) == S_OK, "IPersistFile::Save");
                    pf->vtbl->Release(pf);
                }
                ((IClassFac *)task)->vtbl->Release(task);
            }
            CHECK(ts->vtbl->IsOfType(ts, L"Job441", &IID_ITask) == S_OK, "IsOfType");
            CHECK(ts->vtbl->Delete(ts, L"Job441") == S_OK, "Delete work item");
            ts->vtbl->Release(ts);
        }
        cf->vtbl->Release(cf);
    }
    CHECK(pCun() == S_OK, "mstask DllCanUnloadNow after release");
    FreeLibrary(h);
}

/* ---- 5. mspatcha.dll ---- */
typedef struct { ULONG OffsetInOldFile; ULONG LengthInBytes; } PATCH_IGNORE_T;
static void test_mspatcha(const char *tmp_dir)
{
    HMODULE h = LoadLibraryA("mspatcha.dll");
    CHECK(h != NULL, "LoadLibrary(mspatcha.dll)");
    if (!h) return;

    typedef BOOL (WINAPI *test_buf_t)(BYTE *, ULONG, BYTE *, ULONG, ULONG *, ULONG);
    typedef BOOL (WINAPI *apply_buf_t)(BYTE *, ULONG, BYTE *, ULONG, BYTE **, ULONG, ULONG *, FILETIME *, ULONG, void *, void *);
    typedef BOOL (WINAPI *test_a_t)(LPCSTR, LPCSTR, ULONG);
    typedef BOOL (WINAPI *test_w_t)(LPCWSTR, LPCWSTR, ULONG);
    typedef BOOL (WINAPI *test_h_t)(HANDLE, HANDLE, ULONG);
    typedef BOOL (WINAPI *apply_a_t)(LPCSTR, LPCSTR, LPCSTR, ULONG);
    typedef BOOL (WINAPI *apply_w_t)(LPCWSTR, LPCWSTR, LPCWSTR, ULONG);
    typedef BOOL (WINAPI *apply_exa_t)(LPCSTR, LPCSTR, LPCSTR, ULONG, void *, void *);
    typedef BOOL (WINAPI *apply_exw_t)(LPCWSTR, LPCWSTR, LPCWSTR, ULONG, void *, void *);
    typedef BOOL (WINAPI *apply_h_t)(HANDLE, HANDLE, HANDLE, ULONG);
    typedef BOOL (WINAPI *apply_hex_t)(HANDLE, HANDLE, HANDLE, ULONG, void *, void *);
    typedef BOOL (WINAPI *sig_buf_t)(BYTE *, ULONG, ULONG, void *, ULONG, void *, ULONG, void *, ULONG, LPSTR);
    typedef BOOL (WINAPI *sig_h_t)(HANDLE, ULONG, void *, ULONG, void *, ULONG, void *, ULONG, LPSTR);
    typedef BOOL (WINAPI *sig_a_t)(LPCSTR, ULONG, void *, ULONG, void *, ULONG, void *, ULONG, LPSTR);
    typedef BOOL (WINAPI *sig_w_t)(LPCWSTR, ULONG, void *, ULONG, void *, ULONG, void *, ULONG, LPWSTR);
    typedef INT  (WINAPI *norm_t)(void *, ULONG, ULONG, void *, ULONG, ULONG, ULONG, void *, ULONG, void *);

    test_buf_t  pTestBuf  = (test_buf_t)GetProcAddress(h, "TestApplyPatchToFileByBuffers");
    apply_buf_t pApplyBuf = (apply_buf_t)GetProcAddress(h, "ApplyPatchToFileByBuffers");
    test_a_t    pTestA    = (test_a_t)GetProcAddress(h, "TestApplyPatchToFileA");
    test_w_t    pTestW    = (test_w_t)GetProcAddress(h, "TestApplyPatchToFileW");
    test_h_t    pTestH    = (test_h_t)GetProcAddress(h, "TestApplyPatchToFileByHandles");
    apply_a_t   pApplyA   = (apply_a_t)GetProcAddress(h, "ApplyPatchToFileA");
    apply_w_t   pApplyW   = (apply_w_t)GetProcAddress(h, "ApplyPatchToFileW");
    apply_exa_t pApplyExA = (apply_exa_t)GetProcAddress(h, "ApplyPatchToFileExA");
    apply_exw_t pApplyExW = (apply_exw_t)GetProcAddress(h, "ApplyPatchToFileExW");
    apply_h_t   pApplyH   = (apply_h_t)GetProcAddress(h, "ApplyPatchToFileByHandles");
    apply_hex_t pApplyHEx = (apply_hex_t)GetProcAddress(h, "ApplyPatchToFileByHandlesEx");
    sig_buf_t   pSigBuf   = (sig_buf_t)GetProcAddress(h, "GetFilePatchSignatureByBuffer");
    sig_h_t     pSigH     = (sig_h_t)GetProcAddress(h, "GetFilePatchSignatureByHandle");
    sig_a_t     pSigA     = (sig_a_t)GetProcAddress(h, "GetFilePatchSignatureA");
    sig_w_t     pSigW     = (sig_w_t)GetProcAddress(h, "GetFilePatchSignatureW");
    norm_t      pNorm     = (norm_t)GetProcAddress(h, "NormalizeFileForPatchSignature");
    CHECK(pTestBuf && pApplyBuf && pTestA && pTestW && pTestH && pApplyA && pApplyW &&
          pApplyExA && pApplyExW && pApplyH && pApplyHEx && pSigBuf && pSigH && pSigA && pSigW && pNorm,
          "all 16 mspatcha exports present");

    /* NormalizeFileForPatchSignature & GetFilePatchSignature* */
    BYTE b1[16] = "AAAABBBBCCCCDDDD";
    BYTE b2[16] = "AAAAXXXXCCCCDDDD";
    PATCH_IGNORE_T ig = { 4, 4 };
    char sig1[40] = {}, sig2[40] = {};
    CHECK(pSigBuf(b1, 16, 0, NULL, 1, &ig, 0, NULL, sizeof(sig1), sig1), "GetFilePatchSignatureByBuffer b1");
    CHECK(pSigBuf(b2, 16, 0, NULL, 1, &ig, 0, NULL, sizeof(sig2), sig2), "GetFilePatchSignatureByBuffer b2");
    CHECK(strlen(sig1) == 32 && strcmp(sig1, sig2) == 0, "ignore range produces identical MD5 signature");
    CHECK(pNorm(b1, 16, 0, NULL, 0, 0, 1, &ig, 0, NULL) == 2 && b1[4] == 0 && b1[7] == 0, "NormalizeFileForPatchSignature modifies");
    CHECK(pNorm(b1, 16, 0, NULL, 0, 0, 1, &ig, 0, NULL) == 1, "NormalizeFileForPatchSignature idempotent");
    /* Crafted PE with SizeOfOptionalHeader > fsize must not underflow/OOB-read */
    BYTE crafted_pe[128];
    memset(crafted_pe, 0, sizeof crafted_pe);
    crafted_pe[0] = 'M'; crafted_pe[1] = 'Z';
    *(DWORD *)(crafted_pe + 0x3C) = 0x40;
    memcpy(crafted_pe + 0x40, "PE\0\0", 4);
    *(WORD *)(crafted_pe + 0x40 + 20) = 0x8000; /* opt_sz > fsize */
    CHECK(pNorm(crafted_pe, sizeof(crafted_pe), 0, NULL, 0, 0, 0, NULL, 0, NULL) == 1,
          "NormalizeFileForPatchSignature crafted opt_sz > fsize safe");

    /* Build real PA19 patch and test buffer, file, and handle paths */
    const BYTE old_bytes[] = "Old file content v1.0!";
    const BYTE new_bytes[] = "New patched content v2.0 with extra bytes!";
    BYTE patch[2048];
    static const BYTE wine_new[] = {
        0xf0, 0x9b, 0x50, 0x8e, 0xd9, 0x89, 0x50, 0x0d, 0x9c, 0xd6, 0x8a, 0xf9, 0x6e, 0xb9, 0xef, 0xee,
        0x0f, 0x9c, 0xa6, 0xe1, 0x16, 0x54, 0x80, 0x55, 0x8b, 0x97, 0x65, 0x8d, 0x02, 0xa1, 0x85, 0xea,
        0x51, 0x08, 0xd6, 0xe6, 0x0b, 0x19, 0x01, 0xf5, 0x7f, 0x9d, 0x63, 0x71, 0x58, 0x28, 0x33, 0x70,
        0xa8, 0x93, 0xf8, 0x62, 0x5e, 0x56, 0x11, 0x47, 0x60, 0x22, 0x9e, 0x76, 0x26, 0x8c, 0xfc, 0x41,
        0x97 };
    static const BYTE wine_patch[] = {
        0x50, 0x41, 0x31, 0x39, 0x01, 0x00, 0xc4, 0x00, 0xc5, 0xa5, 0xba, 0x5c, 0xc1, 0x48, 0x7f, 0x15,
        0x2d, 0x01, 0x41, 0x81, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80, 0xd4, 0x52, 0x00, 0x00, 0x30,
        0x10, 0x04, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0xf0, 0x9b,
        0x50, 0x8e, 0xd9, 0x89, 0x50, 0x0d, 0x9c, 0xd6, 0x8a, 0xf9, 0x6e, 0xb9, 0xef, 0xee, 0x0f, 0x9c,
        0xa6, 0xe1, 0x16, 0x54, 0x80, 0x55, 0x8b, 0x97, 0x65, 0x8d, 0x02, 0xa1, 0x85, 0xea, 0x51, 0x08,
        0xd6, 0xe6, 0x0b, 0x19, 0x01, 0xf5, 0x7f, 0x9d, 0x63, 0x71, 0x58, 0x28, 0x33, 0x70, 0xa8, 0x93,
        0xf8, 0x62, 0x5e, 0x56, 0x11, 0x47, 0x60, 0x22, 0x9e, 0x76, 0x26, 0x8c, 0xfc, 0x41, 0x97, 0x00,
        0x0e, 0x73, 0xbf, 0xe4 };
    ULONG out_sz = 0;
    /* the builder makes, byte for byte, a patch Windows 10.0.26100 applies (Wine mspatcha apply_patch.c
     * patch_null_input_uncompressed, both architectures) */
    size_t patch_len = build_pa19_patch(patch, NULL, 0, wine_new, sizeof wine_new, true);
    CHECK(patch_len == sizeof wine_patch && !memcmp(patch, wine_patch, sizeof wine_patch), "the builder makes Wine's patch (%u bytes)", (unsigned)patch_len);
    /* the form the test had is corrupt (its old lines 555, 561, 569, 585, 589, 599 and 600 on
     * Windows 10.0.26100, both architectures) */
    patch_len = build_pa19_patch(patch, old_bytes, sizeof(old_bytes) - 1, new_bytes, sizeof(new_bytes) - 1, false);
    BYTE *none = NULL;
    CHECK(test_crc32(0, patch, patch_len) == 0, "corrupt PA19 test patch CRC32 == 0");
    CHECK(!pTestBuf(patch, (ULONG)patch_len, (BYTE *)old_bytes, sizeof(old_bytes) - 1, &out_sz, 0) && GetLastError() == 0xC00E4102u, "TestApplyPatch corrupt");
    CHECK(!pApplyBuf(patch, (ULONG)patch_len, (BYTE *)old_bytes, sizeof(old_bytes) - 1, &none, 0, &out_sz, NULL, 0, NULL, NULL) &&
          GetLastError() == 0xC00E4102u && !none, "ApplyPatch corrupt");
    CHECK(!pTestBuf(patch, (ULONG)patch_len, (BYTE *)"wrong", 5, &out_sz, 0) && GetLastError() == 0xC00E4102u, "TestApplyPatch corrupt, wrong file");

    patch_len = build_pa19_patch(patch, old_bytes, sizeof(old_bytes) - 1, new_bytes, sizeof(new_bytes) - 1, true);
    CHECK(test_crc32(0, patch, patch_len) == 0xFFFFFFFFu, "PA19 test patch CRC32 == ~0");

    CHECK(pTestBuf(patch, (ULONG)patch_len, (BYTE *)old_bytes, sizeof(old_bytes) - 1, &out_sz, 0) &&
          out_sz == sizeof(new_bytes) - 1, "TestApplyPatchToFileByBuffers");

    BYTE *out_buf = NULL;
    FILETIME ft = { 0, 0 };
    g_patch_cb_calls = 0;
    CHECK(pApplyBuf(patch, (ULONG)patch_len, (BYTE *)old_bytes, sizeof(old_bytes) - 1,
                    &out_buf, 0, &out_sz, &ft, 0, (void *)patch_progress_cb, NULL) &&
          out_buf != NULL && out_sz == sizeof(new_bytes) - 1 &&
          memcmp(out_buf, new_bytes, out_sz) == 0 && g_patch_cb_calls > 0 && (ft.dwLowDateTime || ft.dwHighDateTime),
          "ApplyPatchToFileByBuffers exact output + callback + timestamp");
    if (out_buf) VirtualFree(out_buf, 0, MEM_RELEASE);

    /* Wrong file & PA30 newer format */
    CHECK(!pTestBuf(patch, (ULONG)patch_len, (BYTE *)"wrong", 5, &out_sz, 0) && GetLastError() == 0xC00E4104u,
          "TestApplyPatch wrong file");
    BYTE pa30[20] = "PA30xxxxxxxxxxxxxxxx";
    CHECK(!pTestBuf(pa30, sizeof(pa30), (BYTE *)old_bytes, 5, &out_sz, 0) && GetLastError() == 0xC00E4103u,
          "TestApplyPatch PA30 newer format");

    /* File & handle variants */
    char fp_patch[MAX_PATH], fp_old[MAX_PATH], fp_new[MAX_PATH];
    snprintf(fp_patch, sizeof fp_patch, "%s\\p441.pat", tmp_dir);
    snprintf(fp_old, sizeof fp_old, "%s\\old441.bin", tmp_dir);
    snprintf(fp_new, sizeof fp_new, "%s\\new441.bin", tmp_dir);
    HANDLE hp = CreateFileA(fp_patch, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ, NULL, CREATE_ALWAYS, 0, NULL);
    HANDLE ho = CreateFileA(fp_old, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ, NULL, CREATE_ALWAYS, 0, NULL);
    DWORD wr = 0;
    WriteFile(hp, patch, (DWORD)patch_len, &wr, NULL);
    WriteFile(ho, old_bytes, sizeof(old_bytes) - 1, &wr, NULL);
    CHECK(pTestH(hp, ho, 0), "TestApplyPatchToFileByHandles");
    char sig_h[40] = {};
    CHECK(pSigH(ho, 0, NULL, 0, NULL, 0, NULL, sizeof(sig_h), sig_h) && strlen(sig_h) == 32, "GetFilePatchSignatureByHandle");
    HANDLE hn = CreateFileA(fp_new, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ, NULL, CREATE_ALWAYS, 0, NULL);
    CHECK(pApplyHEx(hp, ho, hn, 0, (void *)patch_progress_cb, NULL), "ApplyPatchToFileByHandlesEx");
    CloseHandle(hn); CloseHandle(hp); CloseHandle(ho);

    char sig_a[40] = {}; WCHAR sig_w[40] = {};
    WCHAR wp_old[MAX_PATH], wp_pat[MAX_PATH], wp_new[MAX_PATH];
    MultiByteToWideChar(CP_ACP, 0, fp_old, -1, wp_old, MAX_PATH);
    MultiByteToWideChar(CP_ACP, 0, fp_patch, -1, wp_pat, MAX_PATH);
    MultiByteToWideChar(CP_ACP, 0, fp_new, -1, wp_new, MAX_PATH);
    CHECK(pSigA(fp_old, 0, NULL, 0, NULL, 0, NULL, sizeof(sig_a), sig_a) && strcmp(sig_a, sig_h) == 0, "GetFilePatchSignatureA");
    CHECK(pSigW(wp_old, 0, NULL, 0, NULL, 0, NULL, sizeof(sig_w), sig_w) && wcslen(sig_w) == 32, "GetFilePatchSignatureW");
    CHECK(pTestA(fp_patch, fp_old, 0) && pTestW(wp_pat, wp_old, 0), "TestApplyPatchToFileA/W");
    CHECK(pApplyA(fp_patch, fp_old, fp_new, 0) && pApplyW(wp_pat, wp_old, wp_new, 0), "ApplyPatchToFileA/W");
    FreeLibrary(h);
}

/* ---- 6 & 7. pdh.dll + rstrtmgr.dll ---- */
static void test_pdh_rstrtmgr(void)
{
    HMODULE hp = LoadLibraryA("pdh.dll");
    CHECK(hp != NULL, "LoadLibrary(pdh.dll)");
    if (hp) {
        typedef LONG (WINAPI *oq_t)(LPCSTR, DWORD_PTR, HANDLE *);
        typedef LONG (WINAPI *vbadd_t)(HANDLE, LPCSTR, HANDLE *);
        typedef LONG (WINAPI *col_t)(HANDLE);
        typedef double (WINAPI *vbget_t)(HANDLE, LONG *);
        typedef LONG (WINAPI *cq_t)(HANDLE);
        oq_t pOq = (oq_t)GetProcAddress(hp, "PdhOpenQueryA");
        vbadd_t pAdd = (vbadd_t)GetProcAddress(hp, "PdhVbAddCounter");
        col_t pCol = (col_t)GetProcAddress(hp, "PdhCollectQueryData");
        vbget_t pGet = (vbget_t)GetProcAddress(hp, "PdhVbGetDoubleCounterValue");
        cq_t pCq = (cq_t)GetProcAddress(hp, "PdhCloseQuery");
        CHECK(pOq && pAdd && pCol && pGet && pCq, "pdh exports present");
        HANDLE q = NULL, c = NULL;
        CHECK(pOq(NULL, 0, &q) == 0, "PdhOpenQueryA");
        CHECK(pAdd(q, "\\Memory\\Available Bytes", &c) == 0 && c != NULL, "PdhVbAddCounter");
        CHECK(pCol(q) == 0, "PdhCollectQueryData");
        LONG st = -1;
        double val = pGet(c, &st);
        CHECK(st == 0 && val > 0.0, "PdhVbGetDoubleCounterValue (st=0x%lx val=%f)", (unsigned long)st, val);
        pCq(q);
        FreeLibrary(hp);
    }

    HMODULE hr = LoadLibraryA("rstrtmgr.dll");
    CHECK(hr != NULL, "LoadLibrary(rstrtmgr.dll)");
    if (hr) {
        typedef DWORD (WINAPI *res_t)(DWORD *);
        res_t pRes = (res_t)GetProcAddress(hr, "RmReserveHeap");
        CHECK(pRes != NULL, "RmReserveHeap exported");
        CHECK(pRes(NULL) == ERROR_SUCCESS, "RmReserveHeap(NULL) default reservation");
        CHECK(pRes((DWORD *)(uintptr_t)0x10) == ERROR_INVALID_PARAMETER, "RmReserveHeap(bad ptr)");
        DWORD huge = 512u * 1024u * 1024u;
        DWORD rh = pRes(&huge);
#if defined(_WIN64)
        CHECK(rh == ERROR_SUCCESS || rh == ERROR_NOT_ENOUGH_MEMORY, "RmReserveHeap(512MB) safe on x64 (r=%lu)", (unsigned long)rh);
        if (rh == ERROR_SUCCESS) { DWORD z = 0; CHECK(pRes(&z) == ERROR_SUCCESS, "RmReserveHeap(0 release 512MB)"); }
#else
        CHECK(rh == ERROR_SUCCESS || rh == ERROR_NOT_ENOUGH_MEMORY, "RmReserveHeap(512MB) safe on i386 (r=%lu)", (unsigned long)rh);
        if (rh == ERROR_SUCCESS) { DWORD z = 0; CHECK(pRes(&z) == ERROR_SUCCESS, "RmReserveHeap(0 release 512MB)"); }
#endif
        DWORD sz = 65536;
        CHECK(pRes(&sz) == ERROR_SUCCESS, "RmReserveHeap(64KB)");
        sz = 131072;
        CHECK(pRes(&sz) == ERROR_SUCCESS, "RmReserveHeap(128KB grow)");
        sz = 0;
        CHECK(pRes(&sz) == ERROR_SUCCESS, "RmReserveHeap(0 release)");
        FreeLibrary(hr);
    }
}

/* ---- 8 & 9. dbghelp.dll + imagehlp.dll ---- */
static int g_mod_cnt = 0, g_sym_cnt = 0;
static BOOL CALLBACK enum_mod64_cb(LPCSTR name, DWORD64 base, PVOID ctx) { (void)name; (void)base; (void)ctx; g_mod_cnt++; return TRUE; }
static BOOL CALLBACK enum_sym64_cb(LPCSTR name, DWORD64 addr, ULONG sz, PVOID ctx) { (void)name; (void)addr; (void)sz; (void)ctx; g_sym_cnt++; return TRUE; }
static BOOL CALLBACK search_cb(void *si, ULONG sz, PVOID ctx) { (void)si; (void)sz; (void)ctx; g_sym_cnt++; return TRUE; }

static void test_dbghelp_imagehlp(const char *tmp_dir)
{
    HMODULE hd = LoadLibraryA("dbghelp.dll");
    CHECK(hd != NULL, "LoadLibrary(dbghelp.dll)");
    if (hd) {
        typedef BOOL (WINAPI *init_t)(HANDLE, LPCSTR, BOOL);
        typedef BOOL (WINAPI *clean_t)(HANDLE);
        typedef BOOL (WINAPI *ms_t)(LPCSTR, LPCSTR, BOOL);
        typedef BOOL (WINAPI *msw_t)(LPCWSTR, LPCWSTR, BOOL);
        typedef BOOL (WINAPI *mf_t)(LPCSTR, LPCSTR, LPSTR *, LPSTR *);
        typedef BOOL (WINAPI *mfw_t)(LPCWSTR, LPCWSTR, LPWSTR *, LPWSTR *);
        typedef BOOL (WINAPI *addsym_t)(HANDLE, DWORD64, LPCSTR, DWORD64, DWORD, DWORD);
        typedef BOOL (WINAPI *em64_t)(HANDLE, void *, void *);
        typedef BOOL (WINAPI *es64_t)(HANDLE, DWORD64, void *, void *);
        typedef BOOL (WINAPI *search_t)(HANDLE, DWORD64, DWORD, DWORD, LPCSTR, DWORD64, void *, void *, DWORD);
        typedef LPSTR (WINAPI *shd_t)(HANDLE, LPCSTR);
        typedef LPWSTR (WINAPI *shdw_t)(HANDLE, LPCWSTR);
        typedef BOOL (WINAPI *spw_t)(HWND);
        typedef void *(WINAPI *eav_t)(void);
        typedef BOOL (WINAPI *sidx_t)(LPCSTR, void *, DWORD);
        typedef BOOL (WINAPI *sidxs_t)(LPCSTR, GUID *, DWORD *, DWORD *, DWORD);
        typedef BOOL (WINAPI *setctx_t)(HANDLE, void *, void *);
        typedef BOOL (WINAPI *scope_t)(HANDLE, DWORD64);
        typedef DWORD (WINAPI *inl_t)(HANDLE, DWORD64);
        typedef BOOL (WINAPI *qinl_t)(HANDLE, DWORD64, DWORD, DWORD64, DWORD64, DWORD *, DWORD *);

        init_t pInit = (init_t)GetProcAddress(hd, "SymInitialize");
        clean_t pClean = (clean_t)GetProcAddress(hd, "SymCleanup");
        ms_t pMs = (ms_t)GetProcAddress(hd, "SymMatchString");
        msw_t pMsW = (msw_t)GetProcAddress(hd, "SymMatchStringW");
        mf_t pMf = (mf_t)GetProcAddress(hd, "SymMatchFileName");
        mfw_t pMfW = (mfw_t)GetProcAddress(hd, "SymMatchFileNameW");
        addsym_t pAddSym = (addsym_t)GetProcAddress(hd, "SymAddSymbol");
        em64_t pEm64 = (em64_t)GetProcAddress(hd, "SymEnumerateModules64");
        es64_t pEs64 = (es64_t)GetProcAddress(hd, "SymEnumerateSymbols64");
        search_t pSearch = (search_t)GetProcAddress(hd, "SymSearch");
        shd_t pShd = (shd_t)GetProcAddress(hd, "SymSetHomeDirectory");
        shdw_t pShdW = (shdw_t)GetProcAddress(hd, "SymSetHomeDirectoryW");
        spw_t pSpw = (spw_t)GetProcAddress(hd, "SymSetParentWindow");
        eav_t pEav = (eav_t)GetProcAddress(hd, "ExtensionApiVersion");
        sidx_t pSidx = (sidx_t)GetProcAddress(hd, "SymSrvGetFileIndexInfo");
        sidxs_t pSidxs = (sidxs_t)GetProcAddress(hd, "SymSrvGetFileIndexes");
        setctx_t pSetCtx = (setctx_t)GetProcAddress(hd, "SymSetContext");
        scope_t pScope = (scope_t)GetProcAddress(hd, "SymSetScopeFromAddr");
        inl_t pInl = (inl_t)GetProcAddress(hd, "SymAddrIncludeInlineTrace");
        qinl_t pQinl = (qinl_t)GetProcAddress(hd, "SymQueryInlineTrace");

        CHECK(pMs && pMsW && pMf && pMfW && pAddSym && pEm64 && pEs64 && pSearch &&
              pShd && pShdW && pSpw && pEav && pSidx && pSidxs && pSetCtx && pScope && pInl && pQinl,
              "dbghelp new exports present");
        CHECK(GetProcAddress(hd, "SymAddSymbolW") && GetProcAddress(hd, "SymEnumSourceFiles") &&
              GetProcAddress(hd, "SymEnumSourceFilesW") && GetProcAddress(hd, "SymEnumSourceLines") &&
              GetProcAddress(hd, "SymEnumSourceLinesW") && GetProcAddress(hd, "SymEnumTypes") &&
              GetProcAddress(hd, "SymEnumTypesW") && GetProcAddress(hd, "SymEnumTypesByName") &&
              GetProcAddress(hd, "SymEnumTypesByNameW") && GetProcAddress(hd, "SymEnumerateModules") &&
              GetProcAddress(hd, "SymEnumerateModulesW64") && GetProcAddress(hd, "SymEnumerateSymbols") &&
              GetProcAddress(hd, "SymMatchStringA") && GetProcAddress(hd, "SymRegisterCallback") &&
              GetProcAddress(hd, "SymRegisterFunctionEntryCallback") && GetProcAddress(hd, "SymRegisterFunctionEntryCallback64") &&
              GetProcAddress(hd, "SymSearchW") && GetProcAddress(hd, "SymSetScopeFromIndex") &&
              GetProcAddress(hd, "SymSetScopeFromInlineContext") && GetProcAddress(hd, "SymSrvGetFileIndexInfoW") &&
              GetProcAddress(hd, "SymSrvGetFileIndexesW") && GetProcAddress(hd, "SymUnDName") &&
              GetProcAddress(hd, "SymUnDName64") && GetProcAddress(hd, "WinDbgExtensionDllInit"),
              "all 42 dbghelp exports resolved");

        CHECK(pMs("HelloWorld", "Hello*", TRUE) && !pMs("HelloWorld", "hello*", TRUE) && pMs("HelloWorld", "hello*", FALSE),
              "SymMatchString");
        CHECK(!pMs("aaaaaaaaaaaaaaaaaaaaaaaaaaaaab", "*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*c", TRUE),
              "SymMatchString pathological wildcards O(N*M)");
        CHECK(pMs("abbc", "*[b]c", TRUE) && !pMs("abbd", "*[b]c", TRUE), "SymMatchString char class with star");
        CHECK(pMsW(L"FooBar123", L"foo*12?", FALSE), "SymMatchStringW");
        LPSTR fs = NULL, ms = NULL;
        CHECK(pMf("C:\\src\\foo\\bar.c", "foo/BAR.c", &fs, &ms), "SymMatchFileName");
        CHECK(pMfW(L"C:\\src\\foo\\bar.c", L"foo\\bar.c", NULL, NULL), "SymMatchFileNameW");
        CHECK(pSpw(NULL), "SymSetParentWindow");
        WORD *ver = (WORD *)pEav();
        CHECK(ver && ver[0] == 5 && ver[1] == 5, "ExtensionApiVersion");

        HANDLE proc = GetCurrentProcess();
        CHECK(pInit(proc, NULL, TRUE), "SymInitialize");
        char *hd_a = pShd(proc, "C:\\SymHome");
        CHECK(hd_a && strcmp(hd_a, "C:\\SymHome") == 0, "SymSetHomeDirectory");
        WCHAR *hd_w = pShdW(proc, NULL);
        CHECK(hd_w && wcscmp(hd_w, L"C:\\SymHome") == 0, "SymSetHomeDirectoryW");

        DWORD64 base = (DWORD64)(uintptr_t)GetModuleHandleA(NULL);
        CHECK(pAddSym(proc, base, "MyCustomSym441", base + 0x1000, 16, 0), "SymAddSymbol");
        g_mod_cnt = 0;
        CHECK(pEm64(proc, (void *)enum_mod64_cb, NULL) && g_mod_cnt > 0, "SymEnumerateModules64");
        g_sym_cnt = 0;
        CHECK(pEs64(proc, base, (void *)enum_sym64_cb, NULL) && g_sym_cnt > 0, "SymEnumerateSymbols64");
        g_sym_cnt = 0;
        CHECK(pSearch(proc, base, 0, 0, "MyCustom*", 0, (void *)search_cb, NULL, 0) && g_sym_cnt == 1, "SymSearch");

        CHECK(pScope(proc, base + 0x1000), "SymSetScopeFromAddr");
        DWORD64 frame[16] = {};
        frame[0] = base + 0x1000;
        CHECK(pSetCtx(proc, frame, NULL), "SymSetContext first");
        CHECK(!pSetCtx(proc, frame, NULL) && GetLastError() == 0, "SymSetContext duplicate returns FALSE+ERROR_SUCCESS");
        CHECK(pInl(proc, base + 0x1000) == 0, "SymAddrIncludeInlineTrace");
        DWORD cctx = 0, cfidx = 99;
        CHECK(pQinl(proc, base + 0x1000, 0, 0, base + 0x1000, &cctx, &cfidx) && cctx == 0x80000000u && cfidx == 0,
              "SymQueryInlineTrace");

        /* SymSrvGetFileIndexInfo / SymSrvGetFileIndexes on own exe */
        char exe[MAX_PATH] = {};
        GetModuleFileNameA(NULL, exe, MAX_PATH);
        BYTE ii[828] = {};
        *(DWORD *)ii = sizeof(ii);
        /* Windows fails an image without a debug directory with ERROR_BAD_EXE_FORMAT (Wine dbghelp path.c,
         * run on Windows); a MinGW exe has none unless linked with --build-id */
        BYTE *self = (BYTE *)GetModuleHandleA(NULL);
        IMAGE_NT_HEADERS *self_nt = (IMAGE_NT_HEADERS *)(self + ((IMAGE_DOS_HEADER *)self)->e_lfanew);
        BOOL has_dbg = self_nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_DEBUG].Size != 0;
        SetLastError(0xdeadbeef);
        BOOL got_idx = pSidx(exe, ii, 0);
        CHECK(has_dbg ? got_idx : !got_idx && GetLastError() == ERROR_BAD_EXE_FORMAT, "SymSrvGetFileIndexInfo(self)");
        GUID g = {}; DWORD d1 = 0, d2 = 0;
        SetLastError(0xdeadbeef);
        got_idx = pSidxs(exe, &g, &d1, &d2, 0);
        CHECK(has_dbg ? got_idx && d1 > 0 : !got_idx && GetLastError() == ERROR_BAD_EXE_FORMAT, "SymSrvGetFileIndexes(self)");

        pClean(proc);
        FreeLibrary(hd);
    }

    HMODULE hi = LoadLibraryA("imagehlp.dll");
    CHECK(hi != NULL, "LoadLibrary(imagehlp.dll)");
    if (hi) {
        typedef BOOL (WINAPI *split_t)(LPSTR, LPCSTR, LPSTR, ULONG);
        typedef BOOL (WINAPI *upd_t)(LPCSTR, LPCSTR, LPSTR, void *);
        typedef BOOL (WINAPI *updex_t)(LPCSTR, LPCSTR, LPSTR, void *, DWORD);
        typedef BOOL (WINAPI *remcv_t)(PCHAR, PCHAR *, ULONG *);
        typedef void (WINAPI *remrel_t)(PCHAR);

        split_t  pSplit  = (split_t)GetProcAddress(hi, "SplitSymbols");
        upd_t    pUpd    = (upd_t)GetProcAddress(hi, "UpdateDebugInfoFile");
        updex_t  pUpdEx  = (updex_t)GetProcAddress(hi, "UpdateDebugInfoFileEx");
        remcv_t  pRemCv  = (remcv_t)GetProcAddress(hi, "RemovePrivateCvSymbolic");
        remrel_t pRemRel = (remrel_t)GetProcAddress(hi, "RemoveRelocations");
        CHECK(pSplit && pUpd && pUpdEx && pRemCv && pRemRel && GetProcAddress(hi, "ReBaseImage64"),
              "all 6 imagehlp exports present");

        /* Copy self exe to temp dir for SplitSymbols + UpdateDebugInfoFile(Ex) + RemoveRelocations */
        char self_exe[MAX_PATH], copy_exe[MAX_PATH], dbg_out[MAX_PATH] = {};
        GetModuleFileNameA(NULL, self_exe, MAX_PATH);
        snprintf(copy_exe, sizeof copy_exe, "%s\\self441.exe", tmp_dir);
        CHECK(CopyFileA(self_exe, copy_exe, FALSE), "CopyFileA self441.exe");
        CHECK(pSplit(copy_exe, tmp_dir, dbg_out, 0) && dbg_out[0] != 0, "SplitSymbols");

        /* Build minimal NT headers for UpdateDebugInfoFileEx */
        BYTE nth[264] = {};
        *(DWORD *)(nth + 0) = 0x00004550u;
        *(DWORD *)(nth + 8) = 0x55667788u; /* new timestamp */
        *(WORD *)(nth + 24) = 0x010Bu;     /* PE32 magic */
        *(DWORD *)(nth + 24 + 56) = 0x10000u;
        *(DWORD *)(nth + 24 + 64) = 0x12345678u;
        char udbg[MAX_PATH] = {};
        CHECK(pUpd(copy_exe, tmp_dir, udbg, nth), "UpdateDebugInfoFile");
        CHECK(!pUpdEx(copy_exe, tmp_dir, udbg, nth, 0x99999999u) && GetLastError() == ERROR_INVALID_DATA,
              "UpdateDebugInfoFileEx wrong OldChecksum");
        CHECK(pUpdEx(copy_exe, tmp_dir, udbg, nth, 0x12345678u), "UpdateDebugInfoFileEx matching OldChecksum");

        pRemRel(copy_exe);

        /* RemovePrivateCvSymbolic on synthetic NB09 OMF blob (1 public + 1 private subsection) */
        BYTE cv[128];
        memset(cv, 0, sizeof cv);
        memcpy(cv, "NB09", 4);
        *(DWORD *)(cv + 4) = 24; /* dir offset */
        memcpy(cv + 8, "PUB!", 4);
        memcpy(cv + 16, "PRIV", 4);
        *(WORD *)(cv + 24) = 16; /* cbDirHeader */
        *(WORD *)(cv + 26) = 12; /* cbDirEntry */
        *(DWORD *)(cv + 28) = 2; /* cDir */
        /* Entry 0: sstGlobalPub (0x129) */
        *(WORD *)(cv + 40) = 0x129; *(DWORD *)(cv + 44) = 8; *(DWORD *)(cv + 48) = 4;
        /* Entry 1: sstSrcModule (0x127, private -> stripped) */
        *(WORD *)(cv + 52) = 0x127; *(DWORD *)(cv + 56) = 16; *(DWORD *)(cv + 60) = 4;
        char *new_cv = NULL; ULONG new_sz = 0;
        CHECK(pRemCv((char *)cv, &new_cv, &new_sz) && new_cv != NULL && new_sz == 8 + 4 + 16 + 12,
              "RemovePrivateCvSymbolic strips private subsection");
        if (new_cv) VirtualFree(new_cv, 0, MEM_RELEASE);
        /* Crafted NB09 with huge/wrapping e.lfo must fail cleanly with ERROR_INVALID_DATA */
        *(DWORD *)(cv + 44) = 0xFFFFFF00u;
        new_cv = NULL; new_sz = 0;
        CHECK(!pRemCv((char *)cv, &new_cv, &new_sz) && GetLastError() == ERROR_INVALID_DATA && new_cv == NULL,
              "RemovePrivateCvSymbolic rejects wrapping lfo");
        FreeLibrary(hi);
    }
}

/* ---- 10. msi.dll ---- */
static void test_msi(void)
{
    HMODULE hm = LoadLibraryA("msi.dll");
    CHECK(hm != NULL, "LoadLibrary(msi.dll)");
    if (!hm) return;

    typedef UINT (WINAPI *cdir_t)(DWORD);
    typedef UINT (WINAPI *mig_t)(LPCWSTR, LPCWSTR, LPCWSTR, DWORD);
    typedef WORD (WINAPI *ldw_t)(DWORD, UINT, LPWSTR, int, WORD);
    typedef WORD (WINAPI *lda_t)(DWORD, UINT, LPSTR, int, WORD);
    typedef UINT (WINAPI *setui_t)(DWORD, HWND *);
    typedef UINT (WINAPI *mbw_t)(HWND, LPCWSTR, LPCWSTR, UINT, WORD, DWORD);
    typedef UINT (WINAPI *mba_t)(HWND, LPCSTR, LPCSTR, UINT, WORD, DWORD);
    typedef UINT (WINAPI *mbexw_t)(HWND, LPCWSTR, LPCWSTR, UINT, DWORD, WORD, DWORD);
    typedef UINT (WINAPI *mbexa_t)(HWND, LPCSTR, LPCSTR, UINT, DWORD, WORD, DWORD);
    typedef UINT (WINAPI *decompw_t)(LPCWSTR, LPWSTR, LPWSTR, LPWSTR, DWORD *);
    typedef UINT (WINAPI *decompa_t)(LPCSTR, LPSTR, LPSTR, LPSTR, DWORD *);
    typedef UINT (WINAPI *sl_addex_t)(LPCSTR, LPCSTR, int, DWORD, LPCSTR, DWORD);
    typedef UINT (WINAPI *sl_enum_t)(LPCSTR, LPCSTR, int, DWORD, DWORD, LPSTR, DWORD *);
    typedef UINT (WINAPI *sl_clr_t)(LPCSTR, LPCSTR, int, DWORD, LPCSTR);
    typedef UINT (WINAPI *sl_addd_t)(LPCSTR, LPCSTR, int, DWORD, DWORD, LPCSTR, LPCSTR);
    typedef UINT (WINAPI *sl_enumd_t)(LPCSTR, LPCSTR, int, DWORD, DWORD, DWORD *, LPSTR, DWORD *, LPSTR, DWORD *);
    typedef UINT (WINAPI *sl_seti_t)(LPCSTR, LPCSTR, int, DWORD, LPCSTR, LPCSTR);
    typedef UINT (WINAPI *sl_geti_t)(LPCSTR, LPCSTR, int, DWORD, LPCSTR, LPSTR, DWORD *);
    typedef UINT (WINAPI *sl_fr_t)(LPCSTR, LPCSTR, DWORD);
    typedef UINT (WINAPI *sl_clra_t)(LPCSTR, LPCSTR, int, DWORD);
    typedef UINT (WINAPI *qfex_t)(LPCSTR, LPCSTR, int, LPCSTR, int *);
    typedef UINT (WINAPI *qcex_t)(LPCSTR, LPCSTR, int, LPCSTR, int *);
    typedef int  (WINAPI *usea_t)(LPCSTR, LPCSTR, DWORD, DWORD);
    typedef UINT (WINAPI *provc_t)(LPCSTR, LPCSTR, LPCSTR, DWORD, LPSTR, DWORD *);

    cdir_t    pCdir   = (cdir_t)GetProcAddress(hm, "MsiCreateAndVerifyInstallerDirectory");
    mig_t     pMig    = (mig_t)GetProcAddress(hm, "Migrate10CachedPackagesW");
    ldw_t     pLdW    = (ldw_t)GetProcAddress(hm, "MsiLoadStringW");
    lda_t     pLdA    = (lda_t)GetProcAddress(hm, "MsiLoadStringA");
    setui_t   pSetUi  = (setui_t)GetProcAddress(hm, "MsiSetInternalUI");
    mbw_t     pMbW    = (mbw_t)GetProcAddress(hm, "MsiMessageBoxW");
    mba_t     pMbA    = (mba_t)GetProcAddress(hm, "MsiMessageBoxA");
    mbexw_t   pMbExW  = (mbexw_t)GetProcAddress(hm, "MsiMessageBoxExW");
    mbexa_t   pMbExA  = (mbexa_t)GetProcAddress(hm, "MsiMessageBoxExA");
    decompw_t pDecW   = (decompw_t)GetProcAddress(hm, "MsiDecomposeDescriptorW");
    decompa_t pDecA   = (decompa_t)GetProcAddress(hm, "MsiDecomposeDescriptorA");
    sl_addex_t pSlAdd = (sl_addex_t)GetProcAddress(hm, "MsiSourceListAddSourceExA");
    sl_enum_t  pSlEnm = (sl_enum_t)GetProcAddress(hm, "MsiSourceListEnumSourcesA");
    sl_clr_t   pSlClr = (sl_clr_t)GetProcAddress(hm, "MsiSourceListClearSourceA");
    sl_addd_t  pSlAdD = (sl_addd_t)GetProcAddress(hm, "MsiSourceListAddMediaDiskA");
    sl_enumd_t pSlEnD = (sl_enumd_t)GetProcAddress(hm, "MsiSourceListEnumMediaDisksA");
    sl_seti_t  pSlSet = (sl_seti_t)GetProcAddress(hm, "MsiSourceListSetInfoA");
    sl_geti_t  pSlGet = (sl_geti_t)GetProcAddress(hm, "MsiSourceListGetInfoA");
    sl_fr_t    pSlFr  = (sl_fr_t)GetProcAddress(hm, "MsiSourceListForceResolutionA");
    sl_clra_t  pSlCA  = (sl_clra_t)GetProcAddress(hm, "MsiSourceListClearAllExA");
    qfex_t     pQfEx  = (qfex_t)GetProcAddress(hm, "MsiQueryFeatureStateExA");
    qcex_t     pQcEx  = (qcex_t)GetProcAddress(hm, "MsiQueryComponentStateA");
    usea_t     pUseA  = (usea_t)GetProcAddress(hm, "MsiUseFeatureExA");
    provc_t    pProvC = (provc_t)GetProcAddress(hm, "MsiProvideComponentA");

    CHECK(pCdir && pMig && pLdW && pLdA && pMbW && pMbA && pMbExW && pMbExA && pDecW && pDecA &&
          pSlAdd && pSlEnm && pSlClr && pSlAdD && pSlEnD && pSlSet && pSlGet && pSlFr && pSlCA &&
          pQfEx && pQcEx && pUseA && pProvC, "msi core new exports present");
    CHECK(GetProcAddress(hm, "MsiProvideComponentW") && GetProcAddress(hm, "MsiProvideQualifiedComponentA") &&
          GetProcAddress(hm, "MsiProvideQualifiedComponentW") && GetProcAddress(hm, "MsiProvideQualifiedComponentExA") &&
          GetProcAddress(hm, "MsiProvideQualifiedComponentExW") && GetProcAddress(hm, "MsiProvideComponentFromDescriptorA") &&
          GetProcAddress(hm, "MsiProvideComponentFromDescriptorW") && GetProcAddress(hm, "MsiQueryComponentStateW") &&
          GetProcAddress(hm, "MsiQueryFeatureStateExW") && GetProcAddress(hm, "MsiReinstallFeatureA") &&
          GetProcAddress(hm, "MsiReinstallFeatureW") && GetProcAddress(hm, "MsiSetFeatureAttributesA") &&
          GetProcAddress(hm, "MsiSetFeatureAttributesW") && GetProcAddress(hm, "MsiSourceListAddSourceA") &&
          GetProcAddress(hm, "MsiSourceListClearAllA") && GetProcAddress(hm, "MsiSourceListClearAllExW") &&
          GetProcAddress(hm, "MsiSourceListClearSourceW") && GetProcAddress(hm, "MsiSourceListEnumMediaDisksW") &&
          GetProcAddress(hm, "MsiSourceListEnumSourcesW") && GetProcAddress(hm, "MsiSourceListForceResolutionW") &&
          GetProcAddress(hm, "MsiSourceListGetInfoW"), "all 44 msi exports resolved");

    CHECK(pCdir(0) == ERROR_SUCCESS, "MsiCreateAndVerifyInstallerDirectory(0)");
    CHECK(pCdir(1) == ERROR_INVALID_PARAMETER, "MsiCreateAndVerifyInstallerDirectory(1)");
    CHECK(pMig(NULL, NULL, NULL, 0) == ERROR_INVALID_PARAMETER, "Migrate10CachedPackagesW(NULL)");
    CHECK(pMig(L"{00000000-0000-0000-0000-00000000441F}", NULL, NULL, 0) == ERROR_UNKNOWN_PRODUCT,
          "Migrate10CachedPackagesW(unknown product)");

    WCHAR sw[64] = {}; char sa[64] = {};
    CHECK(pLdW((DWORD)-1, 1, sw, 64, 0) != 0 && wcscmp(sw, L"Windows Installer") == 0, "MsiLoadStringW");
    CHECK(pLdA((DWORD)-1, 1, sa, 64, 0) != 0 && strcmp(sa, "Windows Installer") == 0, "MsiLoadStringA");

    pSetUi(2 /* INSTALLUILEVEL_NONE */, NULL);
    CHECK(pMbW(NULL, L"hello", L"cap", MB_OK, 0, 0) == IDOK, "MsiMessageBoxW silent");
    CHECK(pMbA(NULL, "hello", "cap", MB_YESNO, 0, 0) == IDYES, "MsiMessageBoxA silent");
    CHECK(pMbExW(NULL, L"hello", L"cap", MB_OK, 0, 0, 0) == IDOK, "MsiMessageBoxExW silent");
    CHECK(pMbExA(NULL, "hello", "cap", MB_OK, 0, 0, 0) == IDOK, "MsiMessageBoxExA silent");

    /* MsiDecomposeDescriptor with base85 GUID (all '!' = zero GUID) */
    const WCHAR *desc_w = L"!!!!!!!!!!!!!!!!!!!!MainFeat>!!!!!!!!!!!!!!!!!!!!";
    WCHAR dp[39] = {}, df[39] = {}, dc[39] = {}; DWORD dused = 0;
    CHECK(pDecW(desc_w, dp, df, dc, &dused) == ERROR_SUCCESS &&
          wcscmp(dp, L"{00000000-0000-0000-0000-000000000000}") == 0 &&
          wcscmp(df, L"MainFeat") == 0 &&
          wcscmp(dc, L"{00000000-0000-0000-0000-000000000000}") == 0 &&
          dused == 49, "MsiDecomposeDescriptorW");
    char dpa[39] = {}, dfa[39] = {}, dca[39] = {};
    CHECK(pDecA("!!!!!!!!!!!!!!!!!!!!MainFeat<", dpa, dfa, dca, &dused) == ERROR_SUCCESS &&
          strcmp(dfa, "MainFeat") == 0 && dca[0] == '\0' && dused == 29, "MsiDecomposeDescriptorA");

    /* Register a synthetic per-machine product in registry to test SourceList + Query*Ex + ProvideComponent */
    const char *prod = "{12345678-1234-1234-1234-1234567890AB}";
    const char *sq   = "876543214321432121432143658709BA";
    const char *comp = "{AABBCCDD-1122-3344-5566-778899AABBCC}";
    const char *sqc  = "DDCCBBAA2211443365568798BBAACCBB";
    (void)sqc;
    HKEY hk = NULL;
    char kbuf[256];
    snprintf(kbuf, sizeof kbuf, "Software\\Classes\\Installer\\Products\\%s", sq);
    CHECK(RegCreateKeyExA(HKEY_LOCAL_MACHINE, kbuf, 0, NULL, 0, KEY_WRITE | KEY_WOW64_64KEY, NULL, &hk, NULL) == 0, "create product key");
    if (hk) { RegSetValueExA(hk, "ProductName", 0, REG_SZ, (const BYTE *)"Test441", 8); RegCloseKey(hk); hk = NULL; }
    snprintf(kbuf, sizeof kbuf, "Software\\Classes\\Installer\\Products\\%s\\SourceList", sq);
    if (RegCreateKeyExA(HKEY_LOCAL_MACHINE, kbuf, 0, NULL, 0, KEY_WRITE | KEY_WOW64_64KEY, NULL, &hk, NULL) == 0) {
        RegCloseKey(hk); hk = NULL;
    }
    snprintf(kbuf, sizeof kbuf, "Software\\Classes\\Installer\\Features\\%s", sq);
    if (RegCreateKeyExA(HKEY_LOCAL_MACHINE, kbuf, 0, NULL, 0, KEY_WRITE | KEY_WOW64_64KEY, NULL, &hk, NULL) == 0) {
        RegSetValueExA(hk, "Core", 0, REG_SZ, (const BYTE *)"", 1); RegCloseKey(hk);
    }
    snprintf(kbuf, sizeof kbuf, "Software\\Microsoft\\Windows\\CurrentVersion\\Installer\\UserData\\S-1-5-18\\Products\\%s\\InstallProperties", sq);
    if (RegCreateKeyExA(HKEY_LOCAL_MACHINE, kbuf, 0, NULL, 0, KEY_WRITE | KEY_WOW64_64KEY, NULL, &hk, NULL) == 0) {
        RegSetValueExA(hk, "DisplayName", 0, REG_SZ, (const BYTE *)"Test441", 8); RegCloseKey(hk);
    }
    snprintf(kbuf, sizeof kbuf, "Software\\Microsoft\\Windows\\CurrentVersion\\Installer\\UserData\\S-1-5-18\\Products\\%s\\Features", sq);
    if (RegCreateKeyExA(HKEY_LOCAL_MACHINE, kbuf, 0, NULL, 0, KEY_WRITE | KEY_WOW64_64KEY, NULL, &hk, NULL) == 0) {
        RegSetValueExA(hk, "Core", 0, REG_SZ, (const BYTE *)"1", 2); RegCloseKey(hk);
    }

    /* SourceList round-trip */
    CHECK(pSlAdd(prod, NULL, 4 /* MACHINE */, 1 /* NETWORK */, "C:\\PkgSrc1", 0) == ERROR_SUCCESS, "MsiSourceListAddSourceExA 1");
    CHECK(pSlAdd(prod, NULL, 4, 1, "C:\\PkgSrc2", 1) == ERROR_SUCCESS, "MsiSourceListAddSourceExA 2 at idx 1");
    char sbuf[128] = {}; DWORD slen = sizeof(sbuf);
    CHECK(pSlEnm(prod, NULL, 4, 1, 0, sbuf, &slen) == ERROR_SUCCESS && strcmp(sbuf, "C:\\PkgSrc2\\") == 0, "MsiSourceListEnumSourcesA[0]");
    slen = sizeof(sbuf);
    CHECK(pSlEnm(prod, NULL, 4, 1, 1, sbuf, &slen) == ERROR_SUCCESS && strcmp(sbuf, "C:\\PkgSrc1\\") == 0, "MsiSourceListEnumSourcesA[1]");
    CHECK(pSlClr(prod, NULL, 4, 1, "C:\\PkgSrc2\\") == ERROR_SUCCESS, "MsiSourceListClearSourceA");
    slen = sizeof(sbuf);
    CHECK(pSlEnm(prod, NULL, 4, 1, 0, sbuf, &slen) == ERROR_SUCCESS && strcmp(sbuf, "C:\\PkgSrc1\\") == 0, "MsiSourceListEnumSourcesA after clear");

    CHECK(pSlAdD(prod, NULL, 4, 0, 1, "VOL1", "Insert Disk 1") == ERROR_SUCCESS, "MsiSourceListAddMediaDiskA");
    DWORD did = 0, vlen = sizeof(sbuf), plen = sizeof(sa);
    CHECK(pSlEnD(prod, NULL, 4, 0, 0, &did, sbuf, &vlen, sa, &plen) == ERROR_SUCCESS &&
          did == 1 && strcmp(sbuf, "VOL1") == 0 && strcmp(sa, "Insert Disk 1") == 0, "MsiSourceListEnumMediaDisksA");

    CHECK(pSlSet(prod, NULL, 4, 0, "PackageName", "test441.msi") == ERROR_SUCCESS, "MsiSourceListSetInfoA PackageName");
    CHECK(pSlSet(prod, NULL, 4, 1 /* MSISOURCETYPE_NETWORK */, "LastUsedSource", "C:\\PkgSrc1\\") == ERROR_SUCCESS, "MsiSourceListSetInfoA LastUsedSource");
    slen = sizeof(sbuf);
    CHECK(pSlGet(prod, NULL, 4, 0, "PackageName", sbuf, &slen) == ERROR_SUCCESS && strcmp(sbuf, "test441.msi") == 0, "MsiSourceListGetInfoA PackageName");
    slen = sizeof(sbuf);
    CHECK(pSlGet(prod, NULL, 4, 0, "LastUsedType", sbuf, &slen) == ERROR_SUCCESS && strcmp(sbuf, "n") == 0, "MsiSourceListGetInfoA LastUsedType");
    CHECK(pSlFr(prod, NULL, 0) == ERROR_SUCCESS, "MsiSourceListForceResolutionA");
    slen = sizeof(sbuf);
    CHECK(pSlGet(prod, NULL, 4, 0, "LastUsedSource", sbuf, &slen) == ERROR_SUCCESS && sbuf[0] == '\0', "ForceResolution cleared LastUsedSource");
    CHECK(pSlCA(prod, NULL, 4, 1) == ERROR_SUCCESS, "MsiSourceListClearAllExA");
    slen = sizeof(sbuf);
    CHECK(pSlEnm(prod, NULL, 4, 1, 0, sbuf, &slen) == ERROR_NO_MORE_ITEMS, "EnumSources empty after ClearAllEx");

    /* Feature & Component state */
    int fstate = -99;
    CHECK(pQfEx(prod, NULL, 4, "Core", &fstate) == ERROR_SUCCESS && fstate == 1 /* INSTALLSTATE_ADVERTISED, for the text "1" (26100, run 16, msi.as_in_the_test.text_1) */, "MsiQueryFeatureStateExA");
    /* MsiUseFeatureEx reports MsiQueryFeatureState: the 1-char UserData value "1" (< 20 chars) is
       INSTALLSTATE_BADCONFIG (Wine msi.c test_MsiQueryFeatureState, 19-char row; 41648048) */
    CHECK(pUseA(prod, "Core", 0, 0) == -6, "MsiUseFeatureExA");
    int cstate = -99;
    CHECK(pQcEx(prod, NULL, 4, comp, &cstate) == 1607 /* ERROR_UNKNOWN_COMPONENT */, "MsiQueryComponentStateA unknown comp");
    /* Clean up synthetic per-machine MSI registration so shared prefix stays isolated (H9T-3) */
    static const char *const msi_parents[3] = {
        "Software\\Classes\\Installer\\Products",
        "Software\\Classes\\Installer\\Features",
        "Software\\Microsoft\\Windows\\CurrentVersion\\Installer\\UserData\\S-1-5-18\\Products",
    };
    for (int i = 0; i < 3; i++) {
        HKEY pk = NULL;
        if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, msi_parents[i], 0, KEY_ALL_ACCESS | KEY_WOW64_64KEY, &pk) == ERROR_SUCCESS) {
            CHECK(RegDeleteTreeA(pk, sq) == ERROR_SUCCESS, "cleanup MSI key %s\\%s", msi_parents[i], sq);
            RegCloseKey(pk);
        }
    }
    FreeLibrary(hm);
}

int main(void)
{
    char tmp_dir[MAX_PATH] = {};
    GetTempPathA(MAX_PATH, tmp_dir);
    strcat(tmp_dir, "p2_diag_441");
    CreateDirectoryA(tmp_dir, NULL);

    test_faultrep();
    test_wimgapi(tmp_dir);
    test_sxs();
    test_mstask();
    test_mspatcha(tmp_dir);
    test_pdh_rstrtmgr();
    test_dbghelp_imagehlp(tmp_dir);
    test_msi();

    if (g_fail == 0) {
        printf("P2 DIAG 441 OK\n");
        return 0;
    }
    fprintf(stderr, "P2 DIAG 441 FAILED (%d failures)\n", g_fail);
    return 1;
}
