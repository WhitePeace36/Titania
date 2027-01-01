/* Regression test for Bug Hunt 83 Domain 2 Part B (`w-h83-p0-av2`):
 *   - H83-AV-02 (P0): advapi32_ext (strip_inherited_aces_acl), mscms (SetStandardColorSpaceProfile/Install/Uninstall/Spooler/RefreshCal),
 *                     odbc32 (SQLWriteFileDSN/SQLReadFileDSN W/A zero-alloc OOM-safe), tdh (TdhCreatePayloadFilter TOCTOU/OOM),
 *                     advapi32_sec_audit_ext (A->W fallible conversion), kernel32_nls_cal_ext (Add/Remove/SetLocal*ComputerNameA)
 *   - H83-AV-04 #3/#4 (P1): shobj (CreatePrivateNamespaceA/OpenPrivateNamespaceA fault-safe alias),
 *                           security_access (CreateProcessAsUserA fault-safe app/cmd/dir + cmd length parity)
 *   - H83-AV-05 (P1): eat_grouped_sat (SecpTranslateNameEx >64 formats + fault-safe out, SaslIdentifyPackageA/W >32 buffers + fault-safe),
 *                     d3drm (IDirect3DRM::Load >256 IIDs)
 *   - H83-AV-06 #1/#3/#4/#5/#6 (P1): netapi32 (Netbios NCBASTAT/NCBSSTAT fault-safe), advapi32_sec_audit_ext (TrusteeAccessToObject lpProperty),
 *                                    winrt_classes_ext (Windows.Storage.Streams.Buffer QI refcount/RO-out),
 *                                    d3dcompiler (D3DPreprocess D3D_COMPILE_STANDARD_FILE_INCLUDE)
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <wchar.h>

static int g_fail;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

/* ---- 1. H83-AV-04 #3: shobj CreatePrivateNamespaceA / OpenPrivateNamespaceA ---- */
static void test_private_namespace_a(void *na_page)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    CHECK(k32 != NULL, "GetModuleHandle(kernel32)");
    if (!k32) return;

    typedef HANDLE (WINAPI *pfn_create_bd_a)(LPCSTR, ULONG);
    typedef BOOL   (WINAPI *pfn_add_sid)(HANDLE *, PSID);
    typedef void   (WINAPI *pfn_del_bd)(HANDLE);
    typedef HANDLE (WINAPI *pfn_create_ns_a)(LPSECURITY_ATTRIBUTES, LPVOID, LPCSTR);
    typedef HANDLE (WINAPI *pfn_open_ns_a)(LPVOID, LPCSTR);
    typedef BOOLEAN (WINAPI *pfn_close_ns)(HANDLE, ULONG);

    pfn_create_bd_a pCreateBd = (pfn_create_bd_a)GetProcAddress(k32, "CreateBoundaryDescriptorA");
    pfn_add_sid     pAddSid   = (pfn_add_sid)GetProcAddress(k32, "AddSIDToBoundaryDescriptor");
    pfn_del_bd      pDelBd    = (pfn_del_bd)GetProcAddress(k32, "DeleteBoundaryDescriptor");
    pfn_create_ns_a pCreateNs = (pfn_create_ns_a)GetProcAddress(k32, "CreatePrivateNamespaceA");
    pfn_open_ns_a   pOpenNs   = (pfn_open_ns_a)GetProcAddress(k32, "OpenPrivateNamespaceA");
    pfn_close_ns    pCloseNs  = (pfn_close_ns)GetProcAddress(k32, "ClosePrivateNamespace");
    CHECK(pCreateBd && pAddSid && pDelBd && pCreateNs && pOpenNs && pCloseNs, "private namespace exports missing");
    if (!pCreateBd || !pAddSid || !pDelBd || !pCreateNs || !pOpenNs || !pCloseNs) return;

    char bd_name[64];
    snprintf(bd_name, sizeof bd_name, "h83_bd_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE bd = pCreateBd(bd_name, 0);
    CHECK(bd != NULL, "CreateBoundaryDescriptorA err=%lu", (unsigned long)GetLastError());
    if (!bd) return;

    SID_IDENTIFIER_AUTHORITY world_auth = SECURITY_WORLD_SID_AUTHORITY;
    PSID world_sid = NULL;
    CHECK(AllocateAndInitializeSid(&world_auth, 1, SECURITY_WORLD_RID, 0, 0, 0, 0, 0, 0, 0, &world_sid), "alloc world sid");
    if (world_sid) {
        CHECK(pAddSid(&bd, world_sid), "AddSIDToBoundaryDescriptor err=%lu", (unsigned long)GetLastError());
        FreeSid(world_sid);
    }

    /* Unmapped alias pointer must fail cleanly with ERROR_NOACCESS instead of crashing */
    SetLastError(0);
    HANDLE h_bad = pCreateNs(NULL, bd, (LPCSTR)na_page);
    CHECK(h_bad == NULL && GetLastError() == ERROR_NOACCESS,
          "CreatePrivateNamespaceA(na) h=%p err=%lu", h_bad, (unsigned long)GetLastError());

    SetLastError(0);
    h_bad = pOpenNs(bd, (LPCSTR)na_page);
    CHECK(h_bad == NULL && GetLastError() == ERROR_NOACCESS,
          "OpenPrivateNamespaceA(na) h=%p err=%lu", h_bad, (unsigned long)GetLastError());

    /* Valid round-trip */
    char alias[64];
    snprintf(alias, sizeof alias, "h83_ns_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE hns = pCreateNs(NULL, bd, alias);
    CHECK(hns != NULL, "CreatePrivateNamespaceA valid err=%lu", (unsigned long)GetLastError());
    if (hns) {
        CHECK(pCloseNs(hns, 1 /* PRIVATE_NAMESPACE_FLAG_DESTROY */), "ClosePrivateNamespace");
    }
    pDelBd(bd);
}

/* ---- 2. H83-AV-04 #4: security_access CreateProcessAsUserA ---- */
static void test_create_process_as_user_a(void *na_page)
{
    HMODULE adv = LoadLibraryA("advapi32.dll");
    CHECK(adv != NULL, "LoadLibrary(advapi32)");
    if (!adv) return;

    typedef BOOL (WINAPI *pfn_cpau_a)(HANDLE, LPCSTR, LPSTR, LPSECURITY_ATTRIBUTES, LPSECURITY_ATTRIBUTES,
                                      BOOL, DWORD, LPVOID, LPCSTR, LPSTARTUPINFOA, LPPROCESS_INFORMATION);
    pfn_cpau_a pCpauA = (pfn_cpau_a)GetProcAddress(adv, "CreateProcessAsUserA");
    CHECK(pCpauA != NULL, "CreateProcessAsUserA missing");
    if (!pCpauA) { FreeLibrary(adv); return; }

    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    memset(&pi, 0, sizeof pi);

    SetLastError(0);
    CHECK(!pCpauA(NULL, (LPCSTR)na_page, NULL, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi) &&
          GetLastError() == ERROR_NOACCESS,
          "CreateProcessAsUserA(na app) err=%lu", (unsigned long)GetLastError());

    SetLastError(0);
    CHECK(!pCpauA(NULL, NULL, (LPSTR)na_page, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi) &&
          GetLastError() == ERROR_NOACCESS,
          "CreateProcessAsUserA(na cmd) err=%lu", (unsigned long)GetLastError());

    SetLastError(0);
    CHECK(!pCpauA(NULL, "nonexistent.exe", NULL, NULL, NULL, FALSE, 0, NULL, (LPCSTR)na_page, &si, &pi) &&
          GetLastError() == ERROR_NOACCESS,
          "CreateProcessAsUserA(na dir) err=%lu", (unsigned long)GetLastError());

    /* Overlong ANSI cmdline parity: 32767 chars -> ERROR_INVALID_PARAMETER */
    char *big_cmd = (char *)malloc(33000);
    CHECK(big_cmd != NULL, "malloc big_cmd");
    if (big_cmd) {
        memset(big_cmd, 'a', 32767);
        big_cmd[32767] = '\0';
        SetLastError(0);
        CHECK(!pCpauA(NULL, NULL, big_cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi) &&
              GetLastError() == ERROR_INVALID_PARAMETER,
              "CreateProcessAsUserA(32767 cmd) err=%lu", (unsigned long)GetLastError());
        free(big_cmd);
    }
    FreeLibrary(adv);
}

/* ---- 3. H83-AV-05 #1/#3: eat_grouped_sat SecpTranslateNameEx & SaslIdentifyPackageA/W ---- */
typedef struct {
    ULONG cbBuffer;
    ULONG BufferType;
    void *pvBuffer;
} SEC_BUF_;

typedef struct {
    ULONG ulVersion;
    ULONG cBuffers;
    SEC_BUF_ *pBuffers;
} SEC_BUF_DESC_;

static void test_eat_grouped_sat(void *na_page, void *ro_page)
{
    HMODULE sec = LoadLibraryA("secur32.dll");
    CHECK(sec != NULL, "LoadLibrary(secur32)");
    if (!sec) return;

    typedef BOOLEAN (WINAPI *pfn_tnex)(LPCWSTR, LPCWSTR, ULONG, const ULONG *, ULONG, LPWSTR **);
    typedef LONG    (WINAPI *pfn_secp_free)(void *);
    typedef LONG    (WINAPI *pfn_sasl_id_a)(void *, void **);
    typedef LONG    (WINAPI *pfn_sasl_id_w)(void *, void **);
    typedef LONG    (WINAPI *pfn_free_ctx_buf)(void *);
    typedef BOOLEAN (WINAPI *pfn_get_user_ex_w)(int, LPWSTR, PULONG);

    pfn_tnex pTnEx = (pfn_tnex)GetProcAddress(sec, "SecpTranslateNameEx");
    pfn_secp_free pSecpFree = (pfn_secp_free)GetProcAddress(sec, "SecpFreeMemory");
    pfn_sasl_id_a pSaslIdA = (pfn_sasl_id_a)GetProcAddress(sec, "SaslIdentifyPackageA");
    pfn_sasl_id_w pSaslIdW = (pfn_sasl_id_w)GetProcAddress(sec, "SaslIdentifyPackageW");
    pfn_free_ctx_buf pFreeCtx = (pfn_free_ctx_buf)GetProcAddress(sec, "FreeContextBuffer");
    pfn_get_user_ex_w pGetUserExW = (pfn_get_user_ex_w)GetProcAddress(sec, "GetUserNameExW");
    CHECK(pTnEx && pSecpFree && pSaslIdA && pSaslIdW && pFreeCtx && pGetUserExW, "secur32 exports missing");
    if (!pTnEx || !pSecpFree || !pSaslIdA || !pSaslIdW || !pFreeCtx || !pGetUserExW) { FreeLibrary(sec); return; }

    /* SecpTranslateNameEx: >64 desired formats (70 formats) must succeed now */
    WCHAR sam[256] = {0};
    ULONG sam_sz = 256;
    CHECK(pGetUserExW(2 /* NameSamCompatible */, sam, &sam_sz), "GetUserNameExW(SAM)");
    ULONG fmts[70];
    for (int i = 0; i < 70; i++) fmts[i] = (i & 1) ? 8 /* NameUserPrincipal */ : 2 /* NameSamCompatible */;
    LPWSTR *out_arr = NULL;
    CHECK(pTnEx(NULL, sam, 2 /* NameSamCompatible */, fmts, 70, &out_arr) && out_arr != NULL,
          "SecpTranslateNameEx(70 fmts) err=%lu", (unsigned long)GetLastError());
    if (out_arr) {
        CHECK(out_arr[0] && wcslen(out_arr[0]) > 0, "SecpTranslateNameEx[0]");
        CHECK(out_arr[69] && wcslen(out_arr[69]) > 0, "SecpTranslateNameEx[69]");
        pSecpFree(out_arr);
    }

    /* Fault-safe bad pointers on SecpTranslateNameEx */
    CHECK(!pTnEx(NULL, sam, 2, (const ULONG *)na_page, 1, &out_arr), "SecpTranslateNameEx(na fmts)");
    CHECK(!pTnEx(NULL, sam, 2, fmts, 1, (LPWSTR **)ro_page), "SecpTranslateNameEx(ro out)");
    CHECK(!pTnEx(NULL, sam, 2, fmts, 1, (LPWSTR **)na_page), "SecpTranslateNameEx(na out)");

    /* SaslIdentifyPackageA/W: >32 buffers (40 buffers) with NTLM token at slot 39 */
    SEC_BUF_ bufs[40];
    memset(bufs, 0, sizeof bufs);
    static const unsigned char ntlm_tok[12] = { 'N','T','L','M','S','S','P',0, 1,0,0,0 };
    bufs[39].cbBuffer = sizeof ntlm_tok;
    bufs[39].BufferType = 2 /* SECBUFFER_TOKEN */;
    bufs[39].pvBuffer = (void *)ntlm_tok;
    SEC_BUF_DESC_ desc = { 0, 40, bufs };
    void *pkg = NULL;
    LONG st = pSaslIdA(&desc, &pkg);
    CHECK(st == 0 && pkg != NULL, "SaslIdentifyPackageA(40 bufs) st=0x%lx", (unsigned long)st);
    if (pkg) pFreeCtx(pkg);

    pkg = NULL;
    st = pSaslIdW(&desc, &pkg);
    CHECK(st == 0 && pkg != NULL, "SaslIdentifyPackageW(40 bufs) st=0x%lx", (unsigned long)st);
    if (pkg) pFreeCtx(pkg);

    /* Fault-safe bad pBuffers / pvBuffer */
    SEC_BUF_DESC_ bad_desc = { 0, 2, (SEC_BUF_ *)na_page };
    pkg = (void *)(uintptr_t)0x1;
    st = pSaslIdA(&bad_desc, &pkg);
    CHECK(st != 0 && pkg == NULL, "SaslIdentifyPackageA(na pBuffers) st=0x%lx", (unsigned long)st);

    SEC_BUF_ bad_buf = { 16, 2, na_page };
    SEC_BUF_DESC_ bad_tok_desc = { 0, 1, &bad_buf };
    st = pSaslIdW(&bad_tok_desc, &pkg);
    CHECK(st != 0 && pkg == NULL, "SaslIdentifyPackageW(na pvBuffer) st=0x%lx", (unsigned long)st);

    FreeLibrary(sec);
}

/* ---- 4. H83-AV-05 #2: d3drm IDirect3DRM::Load >256 IIDs ---- */
typedef struct {
    void *lpBuffer;
    DWORD dSize;
} D3DRMLOADMEMORY_;

static void test_d3drm_load_iids(void)
{
    HMODULE h = LoadLibraryA("d3drm.dll");
    CHECK(h != NULL, "LoadLibrary(d3drm.dll)");
    if (!h) return;

    typedef HRESULT (WINAPI *pfn_create)(void **);
    pfn_create pCreate = (pfn_create)GetProcAddress(h, "Direct3DRMCreate");
    CHECK(pCreate != NULL, "Direct3DRMCreate missing");
    if (!pCreate) { FreeLibrary(h); return; }

    void *rm = NULL;
    HRESULT hr = pCreate(&rm);
    CHECK(SUCCEEDED(hr) && rm != NULL, "Direct3DRMCreate hr=0x%lx", (unsigned long)hr);
    if (FAILED(hr) || !rm) { FreeLibrary(h); return; }

    /* IDirect3DRM vtable: 0=QI, 1=AddRef, 2=Release, ..., 47=Load */
    /* Wait: let's look up Load via minimal X file in memory — check exact slot in d3drm.cpp?
     * Slot 0..2 IUnknown, 3 CreateObject, 4 CreateFrame, 5 CreateMesh, 6 CreateMeshBuilder, 7 CreateFace,
     * 8 CreateAnimation, 9 CreateAnimationSet, 10 CreateTexture, 11 CreateLight, 12 CreateLightRGB,
     * 13 CreateMaterial, 14 CreateDevice, 15 CreateDeviceFromSurface, 16 CreateDeviceFromD3D,
     * 17 CreateDeviceFromClipper, 18 CreateTextureFromSurface, 19 CreateShadow, 20 CreateViewport,
     * 21 CreateWrap, 22 CreateUserVisual, 23 LoadTexture, 24 LoadTextureFromResource, 25 SetSearchPath,
     * 26 AddSearchPath, 27 GetSearchPath, 28 SetDefaultTextureColors, 29 SetDefaultTextureShades,
     * 30 GetDevices, 31 GetNamedObject, 32 EnumerateObjects, 33 Load! */
    void **vt = *(void ***)rm;
    typedef HRESULT (WINAPI *pfn_load)(void *, void *, void *, GUID **, DWORD, DWORD, void *, void *, void *, void *, void *);
    typedef ULONG   (WINAPI *pfn_rel)(void *);
    pfn_load pLoad = (pfn_load)vt[33];
    pfn_rel  pRel  = (pfn_rel)vt[2];

    static const char xfile[] = "xof 0302txt 0032\n";
    D3DRMLOADMEMORY_ mem = { (void *)xfile, (DWORD)(sizeof(xfile) - 1) };
    GUID dummy_guid = { 0x11111111, 0x2222, 0x3333, { 4,5,6,7,8,9,10,11 } };
    GUID *iid_ptrs[300];
    for (int i = 0; i < 300; i++) iid_ptrs[i] = &dummy_guid;

    hr = pLoad(rm, &mem, NULL, iid_ptrs, 300, 0x002 /* D3DRMLOAD_FROMMEMORY */, NULL, NULL, NULL, NULL, NULL);
    CHECK(SUCCEEDED(hr), "IDirect3DRM::Load(300 IIDs) hr=0x%lx", (unsigned long)hr);

    pRel(rm);
    FreeLibrary(h);
}

/* ---- 5. H83-AV-02 #3: odbc32 SQLWriteFileDSN / SQLReadFileDSN ---- */
static void test_odbc_file_dsn(void *na_page, void *ro_page)
{
    HMODULE h = LoadLibraryA("odbccp32.dll");
    if (!h) h = LoadLibraryA("odbc32.dll");
    CHECK(h != NULL, "LoadLibrary(odbccp32/odbc32)");
    if (!h) return;

    typedef BOOL (WINAPI *pfn_w_w)(LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR);
    typedef BOOL (WINAPI *pfn_w_a)(LPCSTR, LPCSTR, LPCSTR, LPCSTR);
    typedef BOOL (WINAPI *pfn_r_w)(LPCWSTR, LPCWSTR, LPCWSTR, LPWSTR, WORD, WORD *);
    typedef BOOL (WINAPI *pfn_r_a)(LPCSTR, LPCSTR, LPCSTR, LPSTR, WORD, WORD *);

    pfn_w_w pWriteW = (pfn_w_w)GetProcAddress(h, "SQLWriteFileDSNW");
    pfn_w_a pWriteA = (pfn_w_a)GetProcAddress(h, "SQLWriteFileDSN");
    pfn_r_w pReadW  = (pfn_r_w)GetProcAddress(h, "SQLReadFileDSNW");
    pfn_r_a pReadA  = (pfn_r_a)GetProcAddress(h, "SQLReadFileDSN");
    CHECK(pWriteW && pWriteA && pReadW && pReadA, "FileDSN exports missing");
    if (!pWriteW || !pWriteA || !pReadW || !pReadA) { FreeLibrary(h); return; }

    char tmp_dir[MAX_PATH], dsn_a[MAX_PATH];
    WCHAR dsn_w[MAX_PATH];
    GetTempPathA(MAX_PATH, tmp_dir);
    snprintf(dsn_a, sizeof dsn_a, "%sh83_test_%lu.dsn", tmp_dir, (unsigned long)GetCurrentProcessId());
    MultiByteToWideChar(CP_ACP, 0, dsn_a, -1, dsn_w, MAX_PATH);
    DeleteFileA(dsn_a);

    CHECK(pWriteA(dsn_a, "ODBC", "DRIVER", "TestDriver"), "SQLWriteFileDSN create");
    CHECK(pWriteW(dsn_w, L"ODBC", L"SERVER", L"localhost"), "SQLWriteFileDSNW add key");
    CHECK(pWriteA(dsn_a, "ODBC", "DRIVER", "UpdatedDriver"), "SQLWriteFileDSN update key");

    char buf_a[128] = {0};
    WORD len_a = 0;
    CHECK(pReadA(dsn_a, "odbc", "driver", buf_a, sizeof buf_a, &len_a) &&
          strcmp(buf_a, "UpdatedDriver") == 0 && len_a == 13,
          "SQLReadFileDSN updated='%s' len=%u", buf_a, (unsigned)len_a);

    WCHAR buf_w[128] = {0};
    WORD len_w = 0;
    CHECK(pReadW(dsn_w, L"ODBC", L"server", buf_w, 128, &len_w) &&
          wcscmp(buf_w, L"localhost") == 0 && len_w == 9,
          "SQLReadFileDSNW len=%u", (unsigned)len_w);

    /* Delete single key, verify other survives */
    CHECK(pWriteA(dsn_a, "ODBC", "DRIVER", NULL), "SQLWriteFileDSN delete key");
    CHECK(!pReadA(dsn_a, "ODBC", "DRIVER", buf_a, sizeof buf_a, &len_a), "deleted key must fail");
    CHECK(pReadW(dsn_w, L"ODBC", L"SERVER", buf_w, 128, &len_w), "sibling key survives");

    /* Delete whole section */
    CHECK(pWriteW(dsn_w, L"ODBC", NULL, NULL), "SQLWriteFileDSNW delete section");
    CHECK(!pReadW(dsn_w, L"ODBC", L"SERVER", buf_w, 128, &len_w), "deleted section must fail");

    /* Fault-safe bad pointers */
    CHECK(!pWriteA((LPCSTR)na_page, "ODBC", "K", "V"), "SQLWriteFileDSN(na path)");
    CHECK(!pReadA(dsn_a, "ODBC", "K", (LPSTR)ro_page, 16, &len_a), "SQLReadFileDSN(ro out)");

    DeleteFileA(dsn_a);
    FreeLibrary(h);
}

/* ---- 6. H83-AV-02 #4: tdh TdhCreatePayloadFilter ---- */
typedef struct {
    USHORT Id;
    UCHAR  Version;
    UCHAR  Channel;
    UCHAR  Level;
    UCHAR  Opcode;
    USHORT Task;
    ULONGLONG Keyword;
} TDH_ED_;

typedef struct {
    LPWSTR FieldName;
    USHORT CompareOp;
    LPWSTR Value;
} TDH_PRED_;

static void test_tdh_payload_filter(void *na_page, void *ro_page)
{
    HMODULE h = LoadLibraryA("tdh.dll");
    CHECK(h != NULL, "LoadLibrary(tdh.dll)");
    if (!h) return;

    typedef ULONG (WINAPI *pfn_create)(const GUID *, const TDH_ED_ *, BOOLEAN, ULONG, const TDH_PRED_ *, void **);
    typedef ULONG (WINAPI *pfn_del)(void **);
    pfn_create pCreate = (pfn_create)GetProcAddress(h, "TdhCreatePayloadFilter");
    pfn_del    pDel    = (pfn_del)GetProcAddress(h, "TdhDeletePayloadFilter");
    CHECK(pCreate && pDel, "tdh payload filter exports missing");
    if (!pCreate || !pDel) { FreeLibrary(h); return; }

    GUID prov = { 0x12345678, 0x1111, 0x2222, { 1,2,3,4,5,6,7,8 } };
    TDH_ED_ ed = { 1, 0, 0, 4, 0, 0, 0 };
    TDH_PRED_ preds[2] = {
        { (LPWSTR)L"FieldA", 0, (LPWSTR)L"ValA" },
        { (LPWSTR)L"FieldB", 0, (LPWSTR)L"" }
    };
    void *flt = NULL;
    ULONG rc = pCreate(&prov, &ed, FALSE, 2, preds, &flt);
    CHECK(rc == ERROR_SUCCESS && flt != NULL, "TdhCreatePayloadFilter valid rc=%lu", (unsigned long)rc);
    if (flt) CHECK(pDel(&flt) == ERROR_SUCCESS && flt == NULL, "TdhDeletePayloadFilter");

    /* Fault-safe bad pointers */
    CHECK(pCreate((const GUID *)na_page, &ed, FALSE, 1, preds, &flt) == ERROR_INVALID_PARAMETER, "Tdh(na prov)");
    CHECK(pCreate(&prov, (const TDH_ED_ *)na_page, FALSE, 1, preds, &flt) == ERROR_INVALID_PARAMETER, "Tdh(na desc)");
    CHECK(pCreate(&prov, &ed, FALSE, 1, (const TDH_PRED_ *)na_page, &flt) == ERROR_INVALID_PARAMETER, "Tdh(na preds)");
    CHECK(pCreate(&prov, &ed, FALSE, 1, preds, (void **)ro_page) == ERROR_INVALID_PARAMETER, "Tdh(ro out)");
    CHECK(pCreate(&prov, &ed, FALSE, 1, preds, (void **)na_page) == ERROR_INVALID_PARAMETER, "Tdh(na out)");

    FreeLibrary(h);
}

/* ---- 7. H83-AV-02 #2: mscms profile/spooler/calibration APIs ---- */
static void test_mscms(void *na_page)
{
    HMODULE h = LoadLibraryA("mscms.dll");
    CHECK(h != NULL, "LoadLibrary(mscms.dll)");
    if (!h) return;

    typedef BOOL (WINAPI *pfn_set_std_a)(LPCSTR, DWORD, LPSTR);
    typedef BOOL (WINAPI *pfn_get_std_a)(LPCSTR, DWORD, LPSTR, PDWORD);
    typedef BOOL (WINAPI *pfn_spool)(LPWSTR, LPWSTR, DWORD);
    typedef BOOL (WINAPI *pfn_refcal)(LPCWSTR, DWORD);

    pfn_set_std_a pSetStdA = (pfn_set_std_a)GetProcAddress(h, "SetStandardColorSpaceProfileA");
    pfn_get_std_a pGetStdA = (pfn_get_std_a)GetProcAddress(h, "GetStandardColorSpaceProfileA");
    pfn_spool     pSpool   = (pfn_spool)GetProcAddress(h, "SpoolerCopyFileEvent");
    pfn_refcal    pRefCal  = (pfn_refcal)GetProcAddress(h, "InternalRefreshCalibration");
    CHECK(pSetStdA && pGetStdA && pSpool && pRefCal, "mscms exports missing");
    if (!pSetStdA || !pGetStdA || !pSpool || !pRefCal) { FreeLibrary(h); return; }

    CHECK(pSetStdA(NULL, 0x73524742u /* LCS_sRGB */, (LPSTR)"h83_srgb.icm"), "SetStandardColorSpaceProfileA");
    char got[260] = {0};
    DWORD gsz = sizeof got;
    CHECK(pGetStdA(NULL, 0x73524742u, got, &gsz) && strstr(got, "h83_srgb.icm") != NULL,
          "GetStandardColorSpaceProfileA got='%s'", got);
    CHECK(!pSetStdA(NULL, 0x73524742u, (LPSTR)na_page), "SetStandardColorSpaceProfileA(na)");
    CHECK(pSetStdA(NULL, 0x73524742u, NULL), "SetStandardColorSpaceProfileA(clear)");

    CHECK(pSpool((LPWSTR)L"H83Printer", (LPWSTR)L"Key", 1), "SpoolerCopyFileEvent(set)");
    CHECK(pSpool((LPWSTR)L"H83Printer", NULL, 2), "SpoolerCopyFileEvent(del)");
    CHECK(pRefCal(L"DISPLAY1", 0), "InternalRefreshCalibration");

    FreeLibrary(h);
}

/* ---- 8. H83-AV-02 #6: kernel32_nls_cal_ext AlternateComputerNameA ---- */
static void test_alt_computer_name_a(void *na_page)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    CHECK(k32 != NULL, "GetModuleHandle(kernel32)");
    if (!k32) return;

    typedef DWORD (WINAPI *pfn_alt_a)(LPCSTR, ULONG);
    pfn_alt_a pAdd = (pfn_alt_a)GetProcAddress(k32, "AddLocalAlternateComputerNameA");
    pfn_alt_a pRem = (pfn_alt_a)GetProcAddress(k32, "RemoveLocalAlternateComputerNameA");
    pfn_alt_a pSet = (pfn_alt_a)GetProcAddress(k32, "SetLocalPrimaryComputerNameA");
    CHECK(pAdd && pRem && pSet, "AltComputerNameA exports missing");
    if (!pAdd || !pRem || !pSet) return;

    CHECK(pAdd((LPCSTR)na_page, 0) == ERROR_NOACCESS, "AddLocalAlternateComputerNameA(na)");
    CHECK(pRem((LPCSTR)na_page, 0) == ERROR_NOACCESS, "RemoveLocalAlternateComputerNameA(na)");
    CHECK(pSet((LPCSTR)na_page, 0) == ERROR_NOACCESS, "SetLocalPrimaryComputerNameA(na)");
    CHECK(pAdd("h83alt.local", 0) == ERROR_SUCCESS, "AddLocalAlternateComputerNameA valid");
    CHECK(pRem("h83alt.local", 0) == ERROR_SUCCESS, "RemoveLocalAlternateComputerNameA valid");
}

/* ---- 9. H83-AV-06 #1: netapi32 Netbios NCBASTAT / NCBSSTAT ---- */
typedef struct {
    UCHAR  ncb_command;
    UCHAR  ncb_retcode;
    UCHAR  ncb_lsn;
    UCHAR  ncb_num;
    PUCHAR ncb_buffer;
    WORD   ncb_length;
    UCHAR  ncb_callname[16];
    UCHAR  ncb_name[16];
    UCHAR  ncb_rto;
    UCHAR  ncb_sto;
    void  (CALLBACK *ncb_post)(void *);
    UCHAR  ncb_lana_num;
    UCHAR  ncb_cmd_cplt;
#ifdef _WIN64
    UCHAR  ncb_reserve[18];
#else
    UCHAR  ncb_reserve[10];
#endif
    HANDLE ncb_event;
} NCB_;

static void test_netbios(void *na_page, void *ro_page)
{
    HMODULE h = LoadLibraryA("netapi32.dll");
    CHECK(h != NULL, "LoadLibrary(netapi32.dll)");
    if (!h) return;

    typedef UCHAR (WINAPI *pfn_netbios)(NCB_ *);
    pfn_netbios pNb = (pfn_netbios)GetProcAddress(h, "Netbios");
    CHECK(pNb != NULL, "Netbios missing");
    if (!pNb) { FreeLibrary(h); return; }

    /* Unmapped pncb -> NRC_BADDR (0x07), no crash */
    CHECK(pNb((NCB_ *)na_page) == 0x07, "Netbios(na pncb)");

    /* NCBENUM valid & read-only/unmapped buffer */
    unsigned char lbuf[64];
    memset(lbuf, 0xCC, sizeof lbuf);
    NCB_ ncb;
    memset(&ncb, 0, sizeof ncb);
    ncb.ncb_command = 0x37 /* NCBENUM */;
    ncb.ncb_buffer = lbuf;
    ncb.ncb_length = sizeof lbuf;
    CHECK(pNb(&ncb) == 0 && lbuf[0] >= 1, "NCBENUM valid rc=%u len=%u", (unsigned)ncb.ncb_retcode, (unsigned)lbuf[0]);

    memset(&ncb, 0, sizeof ncb);
    ncb.ncb_command = 0x37;
    ncb.ncb_buffer = (PUCHAR)ro_page;
    ncb.ncb_length = 64;
    CHECK(pNb(&ncb) == 0x07, "NCBENUM(ro) rc=0x%x", (unsigned)ncb.ncb_retcode);

    /* Reset LANA 0 first */
    memset(&ncb, 0, sizeof ncb);
    ncb.ncb_command = 0x32 /* NCBRESET */;
    ncb.ncb_lana_num = 0;
    CHECK(pNb(&ncb) == 0, "NCBRESET rc=%u", (unsigned)ncb.ncb_retcode);

    /* NCBASTAT valid */
    unsigned char buf[256];
    memset(buf, 0xCC, sizeof buf);
    memset(&ncb, 0, sizeof ncb);
    ncb.ncb_command = 0x33 /* NCBASTAT */;
    ncb.ncb_lana_num = 0;
    ncb.ncb_buffer = buf;
    ncb.ncb_length = sizeof buf;
    ncb.ncb_callname[0] = '*';
    CHECK(pNb(&ncb) == 0 && ncb.ncb_retcode == 0, "NCBASTAT valid rc=%u", (unsigned)ncb.ncb_retcode);

    /* NCBASTAT read-only & unmapped buffer -> NRC_BADDR (0x07) */
    memset(&ncb, 0, sizeof ncb);
    ncb.ncb_command = 0x33;
    ncb.ncb_lana_num = 0;
    ncb.ncb_buffer = (PUCHAR)ro_page;
    ncb.ncb_length = 128;
    ncb.ncb_callname[0] = '*';
    CHECK(pNb(&ncb) == 0x07, "NCBASTAT(ro) rc=0x%x", (unsigned)ncb.ncb_retcode);

    memset(&ncb, 0, sizeof ncb);
    ncb.ncb_command = 0x33;
    ncb.ncb_lana_num = 0;
    ncb.ncb_buffer = (PUCHAR)na_page;
    ncb.ncb_length = 128;
    ncb.ncb_callname[0] = '*';
    CHECK(pNb(&ncb) == 0x07, "NCBASTAT(na) rc=0x%x", (unsigned)ncb.ncb_retcode);

    /* NCBSSTAT valid & RO */
    unsigned char sbuf[32];
    memset(sbuf, 0xAA, sizeof sbuf);
    memset(&ncb, 0, sizeof ncb);
    ncb.ncb_command = 0x34 /* NCBSSTAT */;
    ncb.ncb_lana_num = 0;
    ncb.ncb_buffer = sbuf;
    ncb.ncb_length = sizeof sbuf;
    CHECK(pNb(&ncb) == 0 && sbuf[0] == 0 && sbuf[1] == 0, "NCBSSTAT valid rc=%u", (unsigned)ncb.ncb_retcode);

    memset(&ncb, 0, sizeof ncb);
    ncb.ncb_command = 0x34;
    ncb.ncb_lana_num = 0;
    ncb.ncb_buffer = (PUCHAR)ro_page;
    ncb.ncb_length = 32;
    CHECK(pNb(&ncb) == 0x07, "NCBSSTAT(ro) rc=0x%x", (unsigned)ncb.ncb_retcode);

    FreeLibrary(h);
}

/* ---- 10. H83-AV-02 #1/#5 & H83-AV-06 #4: advapi32_ext TreeReset + advapi32_sec_audit_ext TrusteeAccessToObject ---- */
typedef struct {
    char *lpProperty;
    DWORD Access;
    DWORD fAccessFlags;
    DWORD fReturnedAccess;
} TRUSTEE_ACCESS_A_;

typedef struct {
    void *pMultipleTrustee;
    int   MultipleTrusteeOperation;
    int   TrusteeForm;
    int   TrusteeType;
    char *ptstrName;
} TRUSTEE_A_;

static void test_advapi_sec(void *na_page)
{
    HMODULE adv = LoadLibraryA("advapi32.dll");
    CHECK(adv != NULL, "LoadLibrary(advapi32)");
    if (!adv) return;

    typedef DWORD (WINAPI *pfn_tao_a)(LPCSTR, int, LPCSTR, TRUSTEE_A_ *, ULONG, TRUSTEE_ACCESS_A_ *);
    typedef DWORD (WINAPI *pfn_tree_reset_w)(LPWSTR, int, DWORD, PSID, PSID, PACL, PACL, BOOL, void *, int, void *);
    pfn_tao_a pTaoA = (pfn_tao_a)GetProcAddress(adv, "TrusteeAccessToObjectA");
    pfn_tree_reset_w pTreeResetW = (pfn_tree_reset_w)GetProcAddress(adv, "TreeResetNamedSecurityInfoW");
    CHECK(pTaoA && pTreeResetW, "advapi32 sec exports missing");
    if (!pTaoA || !pTreeResetW) { FreeLibrary(adv); return; }

    /* TrusteeAccessToObjectA with unmapped lpProperty -> ERROR_INVALID_PARAMETER, no crash */
    char tmp_dir[MAX_PATH], fpath[MAX_PATH];
    GetTempPathA(MAX_PATH, tmp_dir);
    snprintf(fpath, sizeof fpath, "%sh83_sec_%lu.tmp", tmp_dir, (unsigned long)GetCurrentProcessId());
    HANDLE hf = CreateFileA(fpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "create temp file");
    if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);

    SID_IDENTIFIER_AUTHORITY world_auth = SECURITY_WORLD_SID_AUTHORITY;
    PSID world_sid = NULL;
    CHECK(AllocateAndInitializeSid(&world_auth, 1, SECURITY_WORLD_RID, 0, 0, 0, 0, 0, 0, 0, &world_sid), "alloc sid");
    if (world_sid) {
        TRUSTEE_A_ tr = { NULL, 0, 0 /* TRUSTEE_IS_SID */, 0, (char *)world_sid };
        TRUSTEE_ACCESS_A_ ta_bad = { (char *)na_page, GENERIC_READ, 1, 0 };
        CHECK(pTaoA(fpath, 1 /* SE_FILE_OBJECT */, NULL, &tr, 1, &ta_bad) == ERROR_INVALID_PARAMETER,
              "TrusteeAccessToObjectA(na lpProperty)");

        TRUSTEE_ACCESS_A_ ta_ok = { NULL, 0, 1, 0 };
        DWORD rc = pTaoA(fpath, 1, NULL, &tr, 1, &ta_ok);
        CHECK(rc == ERROR_SUCCESS, "TrusteeAccessToObjectA valid rc=%lu", (unsigned long)rc);
        FreeSid(world_sid);
    }

    /* TreeResetNamedSecurityInfoW with KeepExplicit on temp directory containing a file */
    WCHAR dir_w[MAX_PATH], child_w[MAX_PATH];
    WCHAR tmp_w[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_w);
    _snwprintf(dir_w, MAX_PATH, L"%sh83_tree_%lu", tmp_w, (unsigned long)GetCurrentProcessId());
    _snwprintf(child_w, MAX_PATH, L"%s\\child.txt", dir_w);
    CreateDirectoryW(dir_w, NULL);
    HANDLE hc = CreateFileW(child_w, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hc != INVALID_HANDLE_VALUE) CloseHandle(hc);

    DWORD trc = pTreeResetW(dir_w, 1 /* SE_FILE_OBJECT */, DACL_SECURITY_INFORMATION,
                            NULL, NULL, NULL, NULL, TRUE /* KeepExplicit */, NULL, 1 /* ProgressInvokeNever */, NULL);
    CHECK(trc == ERROR_SUCCESS, "TreeResetNamedSecurityInfoW(KeepExplicit) rc=%lu", (unsigned long)trc);

    DeleteFileW(child_w);
    RemoveDirectoryW(dir_w);
    DeleteFileA(fpath);
    FreeLibrary(adv);
}

/* ---- 11. H83-AV-06 #5: winrt_classes_ext BufferImpl QI fault-safe no refcount leak ---- */
static void test_winrt_buffer_qi(void *ro_page)
{
    HMODULE combase = LoadLibraryA("combase.dll");
    if (!combase) return;

    typedef HRESULT (WINAPI *pfn_ro_init)(int);
    typedef void    (WINAPI *pfn_ro_uninit)(void);
    typedef HRESULT (WINAPI *pfn_create_hs)(LPCWSTR, UINT32, void **);
    typedef HRESULT (WINAPI *pfn_del_hs)(void *);
    typedef HRESULT (WINAPI *pfn_get_af)(void *, const GUID *, void **);

    pfn_ro_init pRoInit = (pfn_ro_init)GetProcAddress(combase, "RoInitialize");
    pfn_ro_uninit pRoUninit = (pfn_ro_uninit)GetProcAddress(combase, "RoUninitialize");
    pfn_create_hs pCreateHs = (pfn_create_hs)GetProcAddress(combase, "WindowsCreateString");
    pfn_del_hs pDelHs = (pfn_del_hs)GetProcAddress(combase, "WindowsDeleteString");
    pfn_get_af pGetAf = (pfn_get_af)GetProcAddress(combase, "RoGetActivationFactory");
    if (!pRoInit || !pRoUninit || !pCreateHs || !pDelHs || !pGetAf) { FreeLibrary(combase); return; }

    pRoInit(1 /* RO_INIT_MULTITHREADED */);
    static const GUID IID_IBufferFactory = { 0x71af914d, 0xc10f, 0x484b, { 0xbc,0x50,0x14,0xbc,0x62,0x3b,0x3a,0x27 } };
    static const GUID IID_IBuffer        = { 0x905a0fe0, 0xbc53, 0x11df, { 0x8c,0x49,0x00,0x1e,0x4f,0xc6,0x86,0xda } };
    static const WCHAR cls[] = L"Windows.Storage.Streams.Buffer";
    void *hs = NULL;
    if (SUCCEEDED(pCreateHs(cls, (UINT32)wcslen(cls), &hs)) && hs) {
        void *af = NULL;
        HRESULT hr = pGetAf(hs, &IID_IBufferFactory, &af);
        CHECK(SUCCEEDED(hr) && af != NULL, "RoGetActivationFactory(Buffer) hr=0x%lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && af) {
            void **af_vt = *(void ***)af;
            /* IInspectable = 6 slots (0..5), Create(capacity, **out) = slot 6 */
            typedef HRESULT (WINAPI *pfn_create_buf)(void *, UINT32, void **);
            typedef ULONG   (WINAPI *pfn_rel)(void *);
            typedef HRESULT (WINAPI *pfn_qi)(void *, const GUID *, void **);
            void *buf = NULL;
            hr = ((pfn_create_buf)af_vt[6])(af, 64, &buf);
            CHECK(SUCCEEDED(hr) && buf != NULL, "IBufferFactory::Create hr=0x%lx", (unsigned long)hr);
            if (SUCCEEDED(hr) && buf) {
                void **bvt = *(void ***)buf;
                /* QueryInterface with read-only out pointer must fail E_POINTER AND NOT leak a refcount */
                hr = ((pfn_qi)bvt[0])(buf, &IID_IBuffer, (void **)ro_page);
                CHECK(hr == E_POINTER, "Buffer::QI(ro_page) hr=0x%lx", (unsigned long)hr);
                ULONG rem = ((pfn_rel)bvt[2])(buf);
                CHECK(rem == 0, "Buffer::Release after failed QI rem=%lu (refcount leak if != 0)", (unsigned long)rem);
            }
            ((pfn_rel)af_vt[2])(af);
        }
        pDelHs(hs);
    }
    pRoUninit();
    FreeLibrary(combase);
}

/* ---- 12. H83-AV-06 #6: d3dcompiler std_include ---- */
static void test_d3dcompiler_include(void)
{
    HMODULE h = LoadLibraryA("d3dcompiler_47.dll");
    if (!h) return;

    typedef HRESULT (WINAPI *pfn_preproc)(const void *, SIZE_T, LPCSTR, const void *, void *, void **, void **);
    pfn_preproc pPre = (pfn_preproc)GetProcAddress(h, "D3DPreprocess");
    CHECK(pPre != NULL, "D3DPreprocess missing");
    if (!pPre) { FreeLibrary(h); return; }

    char tmp_dir[MAX_PATH], inc_path[MAX_PATH], src_path[MAX_PATH];
    GetTempPathA(MAX_PATH, tmp_dir);
    snprintf(inc_path, sizeof inc_path, "%sh83_inc_%lu.hlsli", tmp_dir, (unsigned long)GetCurrentProcessId());
    snprintf(src_path, sizeof src_path, "%sh83_main_%lu.hlsl", tmp_dir, (unsigned long)GetCurrentProcessId());

    FILE *fp = fopen(inc_path, "wb");
    CHECK(fp != NULL, "create inc file");
    if (fp) {
        fputs("#define H83_VAL 42\n", fp);
        fclose(fp);
    }
    char src[512];
    snprintf(src, sizeof src, "#include \"h83_inc_%lu.hlsli\"\nint f() { return H83_VAL; }\n",
             (unsigned long)GetCurrentProcessId());

    void *code = NULL, *err = NULL;
    HRESULT hr = pPre(src, strlen(src), src_path, NULL, (void *)(uintptr_t)1 /* D3D_COMPILE_STANDARD_FILE_INCLUDE */, &code, &err);
#ifdef _WIN64
    CHECK(SUCCEEDED(hr) && code != NULL, "D3DPreprocess with STANDARD_FILE_INCLUDE hr=0x%lx", (unsigned long)hr);
#else
    /* 32-bit libvkd3d-utils.so.1 may be absent on host (returns HRESULT_FROM_WIN32(ERROR_MOD_NOT_FOUND)) */
    CHECK((SUCCEEDED(hr) && code != NULL) || hr == (HRESULT)0x8007007E,
          "D3DPreprocess with STANDARD_FILE_INCLUDE hr=0x%lx", (unsigned long)hr);
#endif
    typedef ULONG (WINAPI *pfn_rel)(void *);
    if (code) ((pfn_rel)(*(void ***)code)[2])(code);
    if (err)  ((pfn_rel)(*(void ***)err)[2])(err);
    DeleteFileA(inc_path);
    FreeLibrary(h);
}

int main(void)
{
    void *na_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(na_page != NULL && ro_page != NULL, "VirtualAlloc guard pages");
    if (!na_page || !ro_page) return 1;

    test_private_namespace_a(na_page);
    test_create_process_as_user_a(na_page);
    test_eat_grouped_sat(na_page, ro_page);
    test_d3drm_load_iids();
    test_odbc_file_dsn(na_page, ro_page);
    test_tdh_payload_filter(na_page, ro_page);
    test_mscms(na_page);
    test_alt_computer_name_a(na_page);
    test_netbios(na_page, ro_page);
    test_advapi_sec(na_page);
    test_winrt_buffer_qi(ro_page);
    test_d3dcompiler_include();

    VirtualFree(na_page, 0, MEM_RELEASE);
    VirtualFree(ro_page, 0, MEM_RELEASE);

    if (g_fail) {
        fprintf(stderr, "TEST_H83_P0_AV2_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H83_P0_AV2_1440 OK\n");
    return 0;
}
