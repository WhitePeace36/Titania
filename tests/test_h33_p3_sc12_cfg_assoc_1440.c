/*
 * Bug Hunt 33 P3 Wave 11 regression test (test_h33_p3_sc12_cfg_assoc_1440), dual-arch (x64 + i386):
 *  1. H20-S5-34-DISCONNECT (cfgmgr32_ext.cpp / devenum.cpp): CM_Set_DevNode_PropertyW ->
 *     CM_Get_DevNode_PropertyW round-trip, CR_BUFFER_SMALL size/undersized queries,
 *     overwrite, CM_Get_DevNode_Property_Keys, and DEVPROP_TYPE_EMPTY delete.
 *  2. H33-SC-12 (advpack.cpp, samlib.cpp, shlwapi_assoc.cpp, msi_product.cpp, devenum.cpp,
 *     msi_package.cpp): O(N) leading-char stripping parity & large-prefix performance.
 *  3. H11W-18 (shlwapi_assoc.cpp): AssocCreate / IQueryAssociations / AssocQueryStringW sanity.
 */
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); g_fails++; } \
} while (0)

typedef struct {
    GUID fmtid;
    ULONG pid;
} TEST_DEVPROPKEY;

typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR Buffer;
} TEST_UNICODE_STRING;

/* ================================================================== 1. cfgmgr32 / devenum round-trip */
static void test_cfgmgr_devnode_props(void)
{
    HMODULE cm = LoadLibraryA("cfgmgr32.dll");
    CHECK(cm != NULL, "LoadLibrary(cfgmgr32.dll)");
    if (!cm) return;

    typedef DWORD (WINAPI *pfn_loc)(DWORD *, WCHAR *, ULONG);
    typedef DWORD (WINAPI *pfn_setp)(DWORD, const TEST_DEVPROPKEY *, DWORD, const BYTE *, ULONG, ULONG);
    typedef DWORD (WINAPI *pfn_getp)(DWORD, const TEST_DEVPROPKEY *, DWORD *, BYTE *, ULONG *, ULONG);
    typedef DWORD (WINAPI *pfn_keys)(DWORD, TEST_DEVPROPKEY *, ULONG *, ULONG);

    pfn_loc fn_loc = (pfn_loc)(void *)GetProcAddress(cm, "CM_Locate_DevNodeW");
    pfn_setp fn_setp = (pfn_setp)(void *)GetProcAddress(cm, "CM_Set_DevNode_PropertyW");
    pfn_getp fn_getp = (pfn_getp)(void *)GetProcAddress(cm, "CM_Get_DevNode_PropertyW");
    pfn_keys fn_keys = (pfn_keys)(void *)GetProcAddress(cm, "CM_Get_DevNode_Property_Keys");
    CHECK(fn_loc && fn_setp && fn_getp && fn_keys, "cfgmgr32 exports");
    if (!fn_loc || !fn_setp || !fn_getp || !fn_keys) return;

    DWORD dn = 0;
    CHECK(fn_loc(&dn, NULL, 0) == 0 && dn != 0, "CM_Locate_DevNodeW root");

    TEST_DEVPROPKEY k = {
        { 0x14403312, 0xABCD, 0x4321, { 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80 } },
        77
    };

    DWORD pt = 99;
    BYTE buf[64] = { 0 };
    ULONG sz = sizeof(buf);
    DWORD cr = fn_getp(dn, &k, &pt, buf, &sz, 0);
    CHECK(cr == 0x25 /* CR_NO_SUCH_VALUE */ && sz == 0,
          "missing prop expected CR_NO_SUCH_VALUE/sz=0, got cr=0x%lx sz=%lu",
          (unsigned long)cr, (unsigned long)sz);

    /* Set UTF-16 string property (DEVPROP_TYPE_STRING = 18) */
    const WCHAR val1[] = L"TitaniaH33Prop";
    ULONG val1_bytes = (ULONG)sizeof(val1);
    cr = fn_setp(dn, &k, 18 /* DEVPROP_TYPE_STRING */, (const BYTE *)val1, val1_bytes, 0);
    CHECK(cr == 0, "CM_Set_DevNode_PropertyW string cr=0x%lx", (unsigned long)cr);

    /* NULL buffer size query -> CR_BUFFER_SMALL */
    pt = 0; sz = 0;
    cr = fn_getp(dn, &k, &pt, NULL, &sz, 0);
    CHECK(cr == 0x1A /* CR_BUFFER_SMALL */ && pt == 18 && sz == val1_bytes,
          "NULL size query cr=0x%lx pt=%lu sz=%lu want=%lu",
          (unsigned long)cr, (unsigned long)pt, (unsigned long)sz, (unsigned long)val1_bytes);

    /* Undersized non-NULL buffer -> CR_BUFFER_SMALL */
    pt = 0; sz = 4;
    cr = fn_getp(dn, &k, &pt, buf, &sz, 0);
    CHECK(cr == 0x1A /* CR_BUFFER_SMALL */ && pt == 18 && sz == val1_bytes,
          "undersized query cr=0x%lx pt=%lu sz=%lu want=%lu",
          (unsigned long)cr, (unsigned long)pt, (unsigned long)sz, (unsigned long)val1_bytes);

    /* Exact read -> CR_SUCCESS */
    memset(buf, 0, sizeof(buf));
    pt = 0; sz = sizeof(buf);
    cr = fn_getp(dn, &k, &pt, buf, &sz, 0);
    CHECK(cr == 0 && pt == 18 && sz == val1_bytes && memcmp(buf, val1, val1_bytes) == 0,
          "full string read cr=0x%lx pt=%lu sz=%lu",
          (unsigned long)cr, (unsigned long)pt, (unsigned long)sz);

    /* Overwrite with UINT32 (DEVPROP_TYPE_UINT32 = 7) */
    DWORD v32 = 0x12345678u, out32 = 0;
    cr = fn_setp(dn, &k, 7, (const BYTE *)&v32, sizeof(v32), 0);
    CHECK(cr == 0, "CM_Set_DevNode_PropertyW overwrite cr=0x%lx", (unsigned long)cr);
    pt = 0; sz = sizeof(out32);
    cr = fn_getp(dn, &k, &pt, (BYTE *)&out32, &sz, 0);
    CHECK(cr == 0 && pt == 7 && sz == 4 && out32 == v32,
          "overwrite read cr=0x%lx pt=%lu sz=%lu val=0x%lx",
          (unsigned long)cr, (unsigned long)pt, (unsigned long)sz, (unsigned long)out32);

    /* Verify key appears once in CM_Get_DevNode_Property_Keys */
    ULONG kcnt = 0;
    cr = fn_keys(dn, NULL, &kcnt, 0);
    CHECK(cr == 0x1A && kcnt > 0, "CM_Get_DevNode_Property_Keys size cr=0x%lx kcnt=%lu",
          (unsigned long)cr, (unsigned long)kcnt);
    if (kcnt > 0) {
        TEST_DEVPROPKEY *ks = (TEST_DEVPROPKEY *)calloc(kcnt, sizeof(TEST_DEVPROPKEY));
        ULONG kcnt2 = kcnt;
        cr = fn_keys(dn, ks, &kcnt2, 0);
        int hits = 0;
        for (ULONG i = 0; i < kcnt2; i++) {
            if (ks[i].pid == k.pid && memcmp(&ks[i].fmtid, &k.fmtid, sizeof(GUID)) == 0) hits++;
        }
        CHECK(cr == 0 && hits == 1, "CM_Get_DevNode_Property_Keys hits=%d", hits);
        free(ks);
    }

    /* Delete via DEVPROP_TYPE_EMPTY (0) */
    cr = fn_setp(dn, &k, 0, NULL, 0, 0);
    CHECK(cr == 0, "CM_Set_DevNode_PropertyW delete cr=0x%lx", (unsigned long)cr);
    sz = sizeof(out32);
    cr = fn_getp(dn, &k, &pt, (BYTE *)&out32, &sz, 0);
    CHECK(cr == 0x25 && sz == 0, "after delete cr=0x%lx sz=%lu", (unsigned long)cr, (unsigned long)sz);
}

/* ================================================================== 2. advpack / sfc_os SfcConnectToServer */
static void test_advpack_sfc_strip(void)
{
    HMODULE sfc = LoadLibraryA("sfc_os.dll");
    CHECK(sfc != NULL, "LoadLibrary(sfc_os.dll)");
    if (!sfc) return;

    typedef HANDLE (WINAPI *pfn_sfc_conn)(const WCHAR *);
    pfn_sfc_conn fn = (pfn_sfc_conn)(void *)GetProcAddress(sfc, "SfcConnectToServer");
    CHECK(fn != NULL, "SfcConnectToServer export");
    if (!fn) return;

    /* Normal local forms */
    CHECK(fn(L"\\\\localhost") != NULL, "SfcConnectToServer(\\\\localhost)");
    CHECK(fn(L"\\\\.") != NULL, "SfcConnectToServer(\\\\.)");

    /* Large leading backslash run + localhost (O(N), must not stall) */
    const size_t N = 65536;
    WCHAR *big = (WCHAR *)malloc((N + 16) * sizeof(WCHAR));
    CHECK(big != NULL, "malloc big sfc string");
    if (!big) return;
    for (size_t i = 0; i < N; i++) big[i] = L'\\';
    wcscpy(big + N, L"localhost");

    DWORD t0 = GetTickCount();
    HANDLE h = fn(big);
    DWORD dt = GetTickCount() - t0;
    CHECK(h != NULL && dt < 2000, "SfcConnectToServer(65536 slashes + localhost) h=%p dt=%lu", h, (unsigned long)dt);

    /* All slashes -> stripped empty -> RPC_S_SERVER_UNAVAILABLE (1722) */
    big[N] = 0;
    SetLastError(0);
    h = fn(big);
    CHECK(h == NULL && GetLastError() == 1722, "SfcConnectToServer(all slashes) h=%p err=%lu", h, (unsigned long)GetLastError());
    free(big);
}

/* ================================================================== 3. samlib SamConnect pair stripping */
static void test_samlib_strip(void)
{
    HMODULE sam = LoadLibraryA("samlib.dll");
    CHECK(sam != NULL, "LoadLibrary(samlib.dll)");
    if (!sam) return;

    typedef LONG (WINAPI *pfn_sam_conn)(TEST_UNICODE_STRING *, HANDLE *, DWORD, void *);
    typedef LONG (WINAPI *pfn_sam_close)(HANDLE);
    pfn_sam_conn fn_conn = (pfn_sam_conn)(void *)GetProcAddress(sam, "SamConnect");
    pfn_sam_close fn_close = (pfn_sam_close)(void *)GetProcAddress(sam, "SamCloseHandle");
    CHECK(fn_conn && fn_close, "samlib exports");
    if (!fn_conn || !fn_close) return;

    /* Even number of leading backslashes (16384) + "localhost" fits in USHORT UNICODE_STRING */
    const size_t NE = 16384;
    WCHAR *buf = (WCHAR *)malloc((NE + 16) * sizeof(WCHAR));
    CHECK(buf != NULL, "malloc samlib buf");
    if (!buf) return;

    for (size_t i = 0; i < NE; i++) buf[i] = L'\\';
    wcscpy(buf + NE, L"localhost");
    TEST_UNICODE_STRING us;
    us.Length = (USHORT)(wcslen(buf) * sizeof(WCHAR));
    us.MaximumLength = (USHORT)(us.Length + sizeof(WCHAR));
    us.Buffer = buf;

    HANDLE sh = NULL;
    DWORD t0 = GetTickCount();
    LONG st = fn_conn(&us, &sh, 0x000F003Fu /* SAM_SERVER_ALL_ACCESS */, NULL);
    DWORD dt = GetTickCount() - t0;
    CHECK(st == 0 && sh != NULL && dt < 2000, "SamConnect(16384 slashes + localhost) st=0x%lx h=%p dt=%lu",
          (unsigned long)st, sh, (unsigned long)dt);
    if (sh) fn_close(sh);

    /* Odd number of leading backslashes (16385) + "localhost" must preserve the leftover '\\' and fail */
    for (size_t i = 0; i < NE + 1; i++) buf[i] = L'\\';
    wcscpy(buf + NE + 1, L"localhost");
    us.Length = (USHORT)(wcslen(buf) * sizeof(WCHAR));
    us.MaximumLength = (USHORT)(us.Length + sizeof(WCHAR));
    sh = (HANDLE)(uintptr_t)0x1;
    st = fn_conn(&us, &sh, 0x000F003Fu, NULL);
    CHECK(st != 0 && sh == NULL, "SamConnect(16385 odd slashes + localhost) expected fail, got st=0x%lx h=%p",
          (unsigned long)st, sh);

    /* Exact short edge cases: "\\\\" succeeds, "\\\\\\" fails */
    WCHAR s2[] = L"\\\\";
    us.Buffer = s2; us.Length = 4; us.MaximumLength = 6;
    sh = NULL;
    st = fn_conn(&us, &sh, 0x000F003Fu, NULL);
    CHECK(st == 0 && sh != NULL, "SamConnect(\\\\\\\\) st=0x%lx", (unsigned long)st);
    if (sh) fn_close(sh);

    WCHAR s3[] = L"\\\\\\";
    us.Buffer = s3; us.Length = 6; us.MaximumLength = 8;
    sh = NULL;
    st = fn_conn(&us, &sh, 0x000F003Fu, NULL);
    CHECK(st != 0 && sh == NULL, "SamConnect(3 slashes) expected fail st=0x%lx", (unsigned long)st);

    free(buf);
}

/* ================================================================== 4. shlwapi_assoc verb strip + AssocCreate */
static const GUID CLSID_QA = { 0xa07034fd, 0x6caa, 0x4954, { 0xac, 0x3f, 0x97, 0xa2, 0x72, 0x16, 0xf9, 0x8a } };
static const GUID IID_IQA  = { 0xc46ca590, 0x3c3f, 0x11d2, { 0xbe, 0xe6, 0x00, 0x00, 0xf8, 0x05, 0xca, 0x57 } };

typedef struct IQA_vtbl {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Init)(void *, DWORD, const WCHAR *, HKEY, HWND);
    HRESULT (WINAPI *GetString)(void *, DWORD, int, const WCHAR *, WCHAR *, DWORD *);
} IQA_vtbl;
typedef struct { const IQA_vtbl *lpVtbl; } IQA_obj;

static void test_shlwapi_assoc(void)
{
    HMODULE shl = LoadLibraryA("shlwapi.dll");
    CHECK(shl != NULL, "LoadLibrary(shlwapi.dll)");
    if (!shl) return;

    typedef HRESULT (WINAPI *pfn_assoc_create)(GUID, const GUID *, void **);
    typedef HRESULT (WINAPI *pfn_assoc_qstr_w)(DWORD, int, const WCHAR *, const WCHAR *, WCHAR *, DWORD *);
    pfn_assoc_create fn_create = (pfn_assoc_create)(void *)GetProcAddress(shl, "AssocCreate");
    pfn_assoc_qstr_w fn_qstr = (pfn_assoc_qstr_w)(void *)GetProcAddress(shl, "AssocQueryStringW");
    CHECK(fn_create && fn_qstr, "shlwapi assoc exports");
    if (!fn_create || !fn_qstr) return;

    /* Set up HKCU\Software\Classes\.h33sc12 and ProgID with a huge space-padded default verb list */
    HKEY hkExt = NULL, hkProg = NULL, hkShell = NULL, hkCmd = NULL;
    CHECK(RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\Classes\\.h33sc12", 0, NULL, 0, KEY_WRITE, NULL, &hkExt, NULL) == 0,
          "create .h33sc12");
    CHECK(RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\Classes\\H33Sc12.Prog\\shell", 0, NULL, 0, KEY_WRITE, NULL, &hkShell, NULL) == 0,
          "create shell");
    CHECK(RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\Classes\\H33Sc12.Prog\\shell\\h33verb\\command", 0, NULL, 0, KEY_WRITE, NULL, &hkCmd, NULL) == 0,
          "create command");
    if (hkExt && hkShell && hkCmd) {
        const WCHAR progid[] = L"H33Sc12.Prog";
        const WCHAR cmdval[] = L"\"C:\\h33_sc12_runner.exe\" \"%1\"";
        RegSetValueExW(hkExt, NULL, 0, REG_SZ, (const BYTE *)progid, sizeof(progid));
        RegSetValueExW(hkCmd, NULL, 0, REG_SZ, (const BYTE *)cmdval, sizeof(cmdval));

        /* Default verb list: "   ,   <16384 spaces>h33verb   " */
        const size_t NSP = 16384;
        WCHAR *vlist = (WCHAR *)malloc((NSP + 32) * sizeof(WCHAR));
        CHECK(vlist != NULL, "malloc vlist");
        if (vlist) {
            vlist[0] = L' '; vlist[1] = L' '; vlist[2] = L',';
            for (size_t i = 0; i < NSP; i++) vlist[3 + i] = L' ';
            wcscpy(vlist + 3 + NSP, L"h33verb   ");
            RegSetValueExW(hkShell, NULL, 0, REG_SZ, (const BYTE *)vlist, (DWORD)((wcslen(vlist) + 1) * sizeof(WCHAR)));
            free(vlist);
        }

        WCHAR out[256] = { 0 };
        DWORD len = 256;
        DWORD t0 = GetTickCount();
        HRESULT hr = fn_qstr(0, 1 /* ASSOCSTR_COMMAND */, L".h33sc12", NULL, out, &len);
        DWORD dt = GetTickCount() - t0;
        CHECK(hr == S_OK && wcscmp(out, cmdval) == 0 && dt < 2000,
              "AssocQueryStringW(space-padded verb) hr=0x%08lx out='%ls' dt=%lu",
              (unsigned long)hr, out, (unsigned long)dt);

        /* Also exercise AssocCreate -> IQueryAssociations::Init + GetString (H11W-18) */
        IQA_obj *qa = NULL;
        hr = fn_create(CLSID_QA, &IID_IQA, (void **)&qa);
        CHECK(hr == S_OK && qa != NULL, "AssocCreate hr=0x%08lx qa=%p", (unsigned long)hr, (void *)qa);
        if (qa) {
            hr = qa->lpVtbl->Init(qa, 0, L".h33sc12", NULL, NULL);
            CHECK(hr == S_OK, "IQueryAssociations::Init hr=0x%08lx", (unsigned long)hr);
            memset(out, 0, sizeof(out));
            len = 256;
            hr = qa->lpVtbl->GetString(qa, 0, 1 /* ASSOCSTR_COMMAND */, NULL, out, &len);
            CHECK(hr == S_OK && wcscmp(out, cmdval) == 0,
                  "IQueryAssociations::GetString hr=0x%08lx out='%ls'", (unsigned long)hr, out);
            qa->lpVtbl->Release(qa);
        }
    }
    if (hkCmd) RegCloseKey(hkCmd);
    if (hkShell) RegCloseKey(hkShell);
    if (hkProg) RegCloseKey(hkProg);
    if (hkExt) RegCloseKey(hkExt);
    RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\Classes\\H33Sc12.Prog\\shell\\h33verb\\command");
    RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\Classes\\H33Sc12.Prog\\shell\\h33verb");
    RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\Classes\\H33Sc12.Prog\\shell");
    RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\Classes\\H33Sc12.Prog");
    RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\Classes\\.h33sc12");
}

/* ================================================================== 5. msi_product MsiApplyMultiplePatchesW */
static void test_msi_patch_list_strip(void)
{
    HMODULE msi = LoadLibraryA("msi.dll");
    CHECK(msi != NULL, "LoadLibrary(msi.dll)");
    if (!msi) return;

    typedef UINT (WINAPI *pfn_apply_multi)(const WCHAR *, const WCHAR *, const WCHAR *);
    pfn_apply_multi fn = (pfn_apply_multi)(void *)GetProcAddress(msi, "MsiApplyMultiplePatchesW");
    CHECK(fn != NULL, "MsiApplyMultiplePatchesW export");
    if (!fn) return;

    const size_t NSP = 32768;
    WCHAR *buf = (WCHAR *)malloc((NSP + 64) * sizeof(WCHAR));
    CHECK(buf != NULL, "malloc msi buf");
    if (!buf) return;

    /* Blank entry of 32768 spaces -> ERROR_PATCH_PACKAGE_OPEN_FAILED (1635) */
    for (size_t i = 0; i < NSP; i++) buf[i] = L' ';
    buf[NSP] = 0;
    DWORD t0 = GetTickCount();
    UINT r = fn(buf, NULL, NULL);
    DWORD dt = GetTickCount() - t0;
    CHECK(r == 1635 && dt < 2000, "MsiApplyMultiplePatchesW(32768 spaces) r=%u dt=%lu", r, (unsigned long)dt);

    /* 32768 leading spaces + nonexistent file + trailing spaces -> ERROR_FILE_NOT_FOUND (2) */
    wcscpy(buf + NSP, L"C:\\nonexistent_h33_sc12.msp   ");
    t0 = GetTickCount();
    r = fn(buf, NULL, NULL);
    dt = GetTickCount() - t0;
    CHECK(r == ERROR_FILE_NOT_FOUND && dt < 2000, "MsiApplyMultiplePatchesW(spaces + missing) r=%u dt=%lu", r, (unsigned long)dt);

    free(buf);
}

int main(void)
{
    test_cfgmgr_devnode_props();
    test_advpack_sfc_strip();
    test_samlib_strip();
    test_shlwapi_assoc();
    test_msi_patch_list_strip();

    if (g_fails == 0) {
        printf("TEST_H33_P3_SC12_CFG_ASSOC_1440 OK\n");
        return 0;
    }
    fprintf(stderr, "TEST_H33_P3_SC12_CFG_ASSOC_1440 FAILED (%d failures)\n", g_fails);
    return 1;
}
