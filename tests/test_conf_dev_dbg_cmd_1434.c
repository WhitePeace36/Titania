/*
 * Wave 1434 regression test: Win11 26100 Wine conformance burn-down across
 * compstui, serialui, imagehlp, cfgmgr32, hid, and cmd.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <prsht.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int g_pass = 0, g_fail = 0;

#define CHECK(cond) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); } \
} while (0)

/* ================================================================== 1. compstui */
typedef LONG_PTR (WINAPI *PFNCOMPROPSHEET_)(HANDLE, UINT, LPARAM, LPARAM);
typedef struct {
    WORD cbSize;
    WORD Version;
    WORD Flags;
    WORD Reason;
    HANDLE hComPropSheet;
    PFNCOMPROPSHEET_ pfnComPropSheet;
    LPARAM lParamInit;
    ULONG_PTR UserData;
    ULONG_PTR Result;
} PROPSHEETUI_INFO_;
typedef struct {
    WORD cbSize;
    WORD Flags;
    LPWSTR pTitle;
    HWND hWndParent;
    HINSTANCE hInst;
    ULONG_PTR IconID;
} PROPSHEETUI_INFO_HEADER_;
typedef struct {
    WORD cbSize;
    WORD wReserved;
    HANDLE hComPropSheet;
    HANDLE hCPSUIPage;
    PFNCOMPROPSHEET_ pfnComPropSheet;
} PSPINFO_;
typedef LONG (WINAPI *PFNPROPSHEETUI_)(PROPSHEETUI_INFO_ *, LPARAM);
typedef LONG (WINAPI *pfn_CommonPropertySheetUIW)(HWND, PFNPROPSHEETUI_, LPARAM, DWORD *);

static int g_cps_before_init, g_cps_init, g_cps_hdr, g_cps_destroy, g_cps_set_res;
static int g_cps_child_init, g_cps_child_destroy, g_cps_child_destroy_before_root;
static int g_cps_page_init, g_cps_page_pspinfo_ok;
static LPARAM g_cps_destroy_lparam;

#pragma pack(push, 2)
struct {
    DLGTEMPLATE dt;
    WORD menu;
    WORD cls;
    WORD title;
} static const g_empty_dlg_tmpl = {
    { WS_CHILD | WS_CAPTION, 0, 0, 0, 0, 100, 60 },
    0, 0, 0
};
#pragma pack(pop)

static INT_PTR CALLBACK cps_test_dlgproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    (void)wp;
    if (msg == WM_INITDIALOG) {
        PROPSHEETPAGEW *psp = (PROPSHEETPAGEW *)lp;
        PSPINFO_ *pi = (PSPINFO_ *)((BYTE *)lp + psp->dwSize);
        g_cps_page_init++;
        if (psp->dwSize == sizeof(PROPSHEETPAGEW) &&
            psp->pfnDlgProc == cps_test_dlgproc &&
            pi->cbSize == sizeof(PSPINFO_) &&
            pi->wReserved == 0 &&
            pi->hComPropSheet != NULL &&
            pi->hCPSUIPage != NULL &&
            pi->pfnComPropSheet != NULL) {
            g_cps_page_pspinfo_ok = 1;
        }
        PostMessageW(GetParent(hwnd), PSM_PRESSBUTTON, PSBTN_OK, 0);
    }
    return FALSE;
}

static LONG WINAPI cps_child_cb(PROPSHEETUI_INFO_ *info, LPARAM lp)
{
    if (info->Reason == 0 /* INIT */) {
        g_cps_child_init++;
        return (LONG)lp;
    }
    if (info->Reason == 2 /* DESTROY */) {
        g_cps_child_destroy++;
        if (g_cps_destroy == 0) g_cps_child_destroy_before_root = 1;
        return 1;
    }
    return 1;
}

static LONG WINAPI cps_root_cb(PROPSHEETUI_INFO_ *info, LPARAM lp)
{
    switch (info->Reason) {
    case 5: /* BEFORE_INIT */
        g_cps_before_init++;
        CHECK(info->Version == 0 && info->Flags == 0 && !info->hComPropSheet && !info->pfnComPropSheet);
        break;
    case 0: /* INIT */
        g_cps_init++;
        CHECK(info->Version == 0x0100 && info->Flags == 1 && info->hComPropSheet && info->pfnComPropSheet);
        break;
    case 1: /* GET_INFO_HEADER */ {
        PROPSHEETUI_INFO_HEADER_ *hdr = (PROPSHEETUI_INFO_HEADER_ *)lp;
        g_cps_hdr++;
        hdr->hWndParent = NULL;
        if (info->lParamInit == 1) {
            LONG_PTR r0 = info->pfnComPropSheet(info->hComPropSheet, 4 /* ADD_PFNPROPSHEETUIA */, (LPARAM)cps_child_cb, 0);
            CHECK(r0 == 0);
            LONG_PTR r1 = info->pfnComPropSheet(info->hComPropSheet, 5 /* ADD_PFNPROPSHEETUIW */, (LPARAM)cps_child_cb, 1);
            CHECK(r1 != 0);
            PROPSHEETPAGEW psp;
            memset(&psp, 0, sizeof(psp));
            psp.dwSize = sizeof(psp);
            psp.dwFlags = PSP_DLGINDIRECT;
            psp.pResource = &g_empty_dlg_tmpl.dt;
            psp.pfnDlgProc = cps_test_dlgproc;
            LONG_PTR rp = info->pfnComPropSheet(info->hComPropSheet, 1 /* ADD_PROPSHEETPAGEW */, (LPARAM)&psp, 0);
            CHECK(rp != 0);
        }
        break;
    }
    case 2: /* DESTROY */
        g_cps_destroy++;
        g_cps_destroy_lparam = lp;
        break;
    case 3: /* SET_RESULT */
        g_cps_set_res++;
        break;
    }
    return 1;
}

static int g_cps_fail_child_init, g_cps_fail_child_destroy;
static int g_cps_rec_depth, g_cps_rec_max_depth, g_cps_rec_capped;

static LONG WINAPI cps_fail_child_cb(PROPSHEETUI_INFO_ *info, LPARAM lp)
{
    (void)lp;
    if (info->Reason == 0 /* INIT */) {
        g_cps_fail_child_init++;
        PROPSHEETPAGEW psp;
        memset(&psp, 0, sizeof(psp));
        psp.dwSize = sizeof(psp);
        psp.dwFlags = PSP_DLGINDIRECT;
        psp.pResource = &g_empty_dlg_tmpl.dt;
        psp.pfnDlgProc = cps_test_dlgproc;
        LONG_PTR rp = info->pfnComPropSheet(info->hComPropSheet, 1 /* ADD_PROPSHEETPAGEW */, (LPARAM)&psp, 0);
        CHECK(rp != 0);
        return 0; /* fail INIT -> page must be rolled back and destroyed */
    }
    if (info->Reason == 2 /* DESTROY */) {
        g_cps_fail_child_destroy++;
        return 1;
    }
    return 1;
}

static LONG WINAPI cps_recursive_child_cb(PROPSHEETUI_INFO_ *info, LPARAM lp)
{
    (void)lp;
    if (info->Reason == 0 /* INIT */) {
        g_cps_rec_depth++;
        if (g_cps_rec_depth > g_cps_rec_max_depth) g_cps_rec_max_depth = g_cps_rec_depth;
        LONG_PTR r = info->pfnComPropSheet(info->hComPropSheet, 5 /* ADD_PFNPROPSHEETUIW */, (LPARAM)cps_recursive_child_cb, 0);
        if (r == 0) g_cps_rec_capped = 1;
        g_cps_rec_depth--;
        return 1;
    }
    return 1;
}

static LONG WINAPI cps_fail_root_cb(PROPSHEETUI_INFO_ *info, LPARAM lp)
{
    (void)lp;
    if (info->Reason == 5 /* BEFORE_INIT */) return 1;
    if (info->Reason == 0 /* INIT */) {
        /* 1. Invalid hComPropSheet handles must return 0 safely */
        char bogus[128];
        memset(bogus, 0x55, sizeof(bogus));
        CHECK(info->pfnComPropSheet(NULL, 8 /* GET_PAGECOUNT */, 0, 0) == 0);
        CHECK(info->pfnComPropSheet((HANDLE)(ULONG_PTR)0x1234, 8, 0, 0) == 0);
        CHECK(info->pfnComPropSheet((HANDLE)bogus, 8, 0, 0) == 0);

        /* 2. Failed child that added a page rolls back page count cleanly */
        LONG_PTR before_cnt = info->pfnComPropSheet(info->hComPropSheet, 8 /* GET_PAGECOUNT */, 0, 0);
        LONG_PTR rf = info->pfnComPropSheet(info->hComPropSheet, 5, (LPARAM)cps_fail_child_cb, 0);
        CHECK(rf == 0);
        LONG_PTR after_cnt = info->pfnComPropSheet(info->hComPropSheet, 8 /* GET_PAGECOUNT */, 0, 0);
        CHECK(after_cnt == before_cnt);

        /* 3. Recursive child depth cap stops cleanly at 64 */
        g_cps_rec_depth = g_cps_rec_max_depth = g_cps_rec_capped = 0;
        LONG_PTR rr = info->pfnComPropSheet(info->hComPropSheet, 5, (LPARAM)cps_recursive_child_cb, 0);
        CHECK(rr != 0 && g_cps_rec_capped == 1 && g_cps_rec_max_depth == 64);

        /* 4. Add a valid child + page then fail root INIT -> child DESTROY runs before root DESTROY */
        LONG_PTR rc = info->pfnComPropSheet(info->hComPropSheet, 5, (LPARAM)cps_child_cb, 1);
        CHECK(rc != 0);
        PROPSHEETPAGEW psp;
        memset(&psp, 0, sizeof(psp));
        psp.dwSize = sizeof(psp);
        psp.dwFlags = PSP_DLGINDIRECT;
        psp.pResource = &g_empty_dlg_tmpl.dt;
        psp.pfnDlgProc = cps_test_dlgproc;
        CHECK(info->pfnComPropSheet(info->hComPropSheet, 1, (LPARAM)&psp, 0) != 0);
        return 0; /* fail root INIT */
    }
    if (info->Reason == 2 /* DESTROY */) {
        g_cps_destroy++;
        g_cps_destroy_lparam = lp;
        return 1;
    }
    return 1;
}

static void test_compstui(void)
{
    HMODULE h = LoadLibraryA("compstui.dll");
    CHECK(h != NULL);
    if (!h) return;
    pfn_CommonPropertySheetUIW pUI = (pfn_CommonPropertySheetUIW)GetProcAddress(h, "CommonPropertySheetUIW");
    CHECK(pUI != NULL);
    if (!pUI) return;

    DWORD res = 0xdeadbeef;
    SetLastError(0xdeadbeef);
    LONG r = pUI(NULL, NULL, 0, &res);
    CHECK(r == -1 /* ERR_CPSUI_GETLASTERROR */);
    CHECK(res == 0xdeadbeef);
    CHECK(GetLastError() == 0);

    g_cps_before_init = g_cps_init = g_cps_hdr = g_cps_destroy = g_cps_set_res = 0;
    res = 0xdeadbeef;
    r = pUI((HWND)(ULONG_PTR)0x4321, cps_root_cb, 0, &res);
    CHECK(r == -8 /* ERR_CPSUI_NO_PROPSHEETPAGE */);
    CHECK(res == 0);
    CHECK(g_cps_before_init == 1 && g_cps_init == 1 && g_cps_hdr == 1 && g_cps_destroy == 1);
    CHECK(g_cps_set_res == 0 && g_cps_destroy_lparam == 0);

    g_cps_before_init = g_cps_init = g_cps_hdr = g_cps_destroy = g_cps_set_res = 0;
    g_cps_child_init = g_cps_child_destroy = g_cps_child_destroy_before_root = 0;
    g_cps_page_init = g_cps_page_pspinfo_ok = 0;
    res = 0xdeadbeef;
    r = pUI((HWND)(ULONG_PTR)0x4321, cps_root_cb, 1, &res);
    CHECK(r == 1 /* CPSUI_OK */);
    CHECK(res == 0);
    CHECK(g_cps_child_init == 2 && g_cps_child_destroy == 2 && g_cps_child_destroy_before_root == 1);
    CHECK(g_cps_page_init == 1 && g_cps_page_pspinfo_ok == 1);
    CHECK(g_cps_destroy == 1 && g_cps_destroy_lparam != 0 && g_cps_set_res == 0);

    /* Failed INIT cleanup + bad hComPropSheet + failed child rollback + recursion depth cap */
    g_cps_child_init = g_cps_child_destroy = g_cps_child_destroy_before_root = 0;
    g_cps_fail_child_init = g_cps_fail_child_destroy = 0;
    g_cps_destroy = 0;
    g_cps_destroy_lparam = 99;
    res = 0xdeadbeef;
    r = pUI(NULL, cps_fail_root_cb, 0, &res);
    CHECK(r == 0 /* CPSUI_CANCEL */ && res == 0);
    CHECK(g_cps_fail_child_init == 1 && g_cps_fail_child_destroy == 1);
    CHECK(g_cps_child_init == 1 && g_cps_child_destroy == 1 && g_cps_child_destroy_before_root == 1);
    CHECK(g_cps_destroy == 1 && g_cps_destroy_lparam == 0);
    FreeLibrary(h);
}

/* ================================================================== 2. serialui */
typedef DWORD (WINAPI *pfn_drvCommConfigDialogA)(LPCSTR, HWND, LPCOMMCONFIG);
typedef DWORD (WINAPI *pfn_drvCommConfigDialogW)(LPCWSTR, HWND, LPCOMMCONFIG);
typedef DWORD (WINAPI *pfn_drvGetDefaultCommConfigA)(LPCSTR, LPCOMMCONFIG, LPDWORD);
typedef DWORD (WINAPI *pfn_drvGetDefaultCommConfigW)(LPCWSTR, LPCOMMCONFIG, LPDWORD);
typedef DWORD (WINAPI *pfn_drvSetDefaultCommConfigW)(LPCWSTR, LPCOMMCONFIG, DWORD);

static void test_serialui(void)
{
    HMODULE h = LoadLibraryA("serialui.dll");
    CHECK(h != NULL);
    if (!h) return;
    pfn_drvCommConfigDialogA pDlgA = (pfn_drvCommConfigDialogA)GetProcAddress(h, "drvCommConfigDialogA");
    pfn_drvCommConfigDialogW pDlgW = (pfn_drvCommConfigDialogW)GetProcAddress(h, "drvCommConfigDialogW");
    pfn_drvGetDefaultCommConfigA pGetA = (pfn_drvGetDefaultCommConfigA)GetProcAddress(h, "drvGetDefaultCommConfigA");
    pfn_drvGetDefaultCommConfigW pGetW = (pfn_drvGetDefaultCommConfigW)GetProcAddress(h, "drvGetDefaultCommConfigW");
    pfn_drvSetDefaultCommConfigW pSetW = (pfn_drvSetDefaultCommConfigW)GetProcAddress(h, "drvSetDefaultCommConfigW");
    CHECK(pDlgA && pDlgW && pGetA && pGetW && pSetW);
    if (!pDlgA || !pDlgW || !pGetA || !pGetW || !pSetW) return;

    COMMCONFIG cc;
    memset(&cc, 0, sizeof(cc));
    CHECK(pDlgA("com1", NULL, &cc) == ERROR_INSUFFICIENT_BUFFER);
    CHECK(pDlgW(L"com1", NULL, &cc) == ERROR_INSUFFICIENT_BUFFER);
    CHECK(pDlgA("", NULL, &cc) == ERROR_INSUFFICIENT_BUFFER);
    CHECK(pDlgW(L"", NULL, &cc) == ERROR_INSUFFICIENT_BUFFER);
    CHECK(pDlgA("com1", NULL, NULL) == ERROR_INVALID_PARAMETER);
    CHECK(pDlgW(NULL, NULL, &cc) == ERROR_INVALID_PARAMETER);

    cc.dwSize = sizeof(cc);
    CHECK(pDlgA("", NULL, &cc) == ERROR_BADKEY);
    CHECK(pDlgW(L"", NULL, &cc) == ERROR_BADKEY);
    CHECK(pDlgW(L"com0", NULL, &cc) == ERROR_BADKEY);
    CHECK(pDlgW(L"com1:", NULL, &cc) == ERROR_BADKEY);

    DWORD sz = sizeof(cc);
    CHECK(pGetA("com1", NULL, &sz) == ERROR_INVALID_PARAMETER);
    CHECK(pGetW(L"com1", NULL, &sz) == ERROR_INVALID_PARAMETER);
    CHECK(pGetW(L"com0", &cc, &sz) == ERROR_BADKEY);
    CHECK(pGetW(L"com1:", &cc, &sz) == ERROR_BADKEY);
    CHECK(pGetW(L"", &cc, &sz) == ERROR_BADKEY);
    sz = sizeof(cc) - 1;
    CHECK(pGetW(L"com1", &cc, &sz) == ERROR_INSUFFICIENT_BUFFER && sz >= sizeof(cc));
    sz = sizeof(cc);
    CHECK(pGetW(L"com1", &cc, &sz) == ERROR_SUCCESS && cc.dwSize == sizeof(cc));
    CHECK(pSetW(L"com0", &cc, sizeof(cc)) == ERROR_BADKEY);
    CHECK(pSetW(L"com1:", &cc, sizeof(cc)) == ERROR_BADKEY);
    FreeLibrary(h);
}

/* ================================================================== 3. imagehlp */
typedef BOOL (WINAPI *DIGEST_FN_)(PVOID, PBYTE, DWORD);
typedef BOOL (WINAPI *pfn_ImageGetDigestStream)(HANDLE, DWORD, DIGEST_FN_, PVOID);

struct digest_rec {
    int count;
    DWORD lens[16];
};

static BOOL WINAPI digest_cb(PVOID handle, PBYTE data, DWORD len)
{
    (void)data;
    struct digest_rec *r = (struct digest_rec *)handle;
    if (r->count < 16) r->lens[r->count] = len;
    r->count++;
    return TRUE;
}

#pragma pack(push, 1)
struct min_imp64 {
    IMAGE_IMPORT_DESCRIPTOR descs[2];
    IMAGE_THUNK_DATA64 oft[2];
    IMAGE_THUNK_DATA64 ft[2];
    struct { WORD hint; char name[0x20]; } ibn;
    char dll[0x10];
};
struct min_pe64 {
    IMAGE_DOS_HEADER dos;
    char pad1[0x50 - sizeof(IMAGE_DOS_HEADER)];
    IMAGE_NT_HEADERS64 nt;
    IMAGE_SECTION_HEADER sec[2];
    char pad2[0x200 - 0x50 - sizeof(IMAGE_NT_HEADERS64) - 2 * sizeof(IMAGE_SECTION_HEADER)];
    unsigned char text[0x200];
    struct min_imp64 idata;
    char pad3[0x200 - sizeof(struct min_imp64)];
};
#pragma pack(pop)

typedef BOOL (WINAPI *PIMAGEHLP_STATUS_ROUTINE_)(UINT, LPCSTR, LPCSTR, ULONG_PTR, ULONG_PTR);
typedef BOOL (WINAPI *pfn_BindImageEx)(DWORD, LPCSTR, LPCSTR, LPCSTR, PIMAGEHLP_STATUS_ROUTINE_);

static int g_bind_k32_mod, g_bind_shlwapi_mod, g_bind_exitproc, g_bind_ord117;
static ULONG_PTR g_bind_exitproc_va, g_bind_ord117_va;

static BOOL WINAPI test_bind_cb(UINT reason, LPCSTR img, LPCSTR mod, ULONG_PTR va, ULONG_PTR param)
{
    (void)img;
    if (reason == 5 /* BindImportModule */) {
        if (mod && !_stricmp(mod, "KERNEL32.DLL")) g_bind_k32_mod++;
        if (mod && !_stricmp(mod, "SHLWAPI.DLL")) g_bind_shlwapi_mod++;
    } else if (reason == 6 /* BindImportProcedure */) {
        const char *sym = (const char *)param;
        if (sym && !strcmp(sym, "ExitProcess")) { g_bind_exitproc++; g_bind_exitproc_va = va; }
        if (sym && !strcmp(sym, "Ordinal117")) { g_bind_ord117++; g_bind_ord117_va = va; }
    }
    return TRUE;
}

#pragma pack(push, 1)
struct bind_imp64 {
    IMAGE_IMPORT_DESCRIPTOR descs[3];
    IMAGE_THUNK_DATA64 oft0[2];
    IMAGE_THUNK_DATA64 ft0[2];
    IMAGE_THUNK_DATA64 oft1[2];
    IMAGE_THUNK_DATA64 ft1[2];
    struct { WORD hint; char name[0x20]; } ibn;
    char dll0[0x10];
    char dll1[0x10];
};
struct bind_pe64 {
    IMAGE_DOS_HEADER dos;
    char pad1[0x50 - sizeof(IMAGE_DOS_HEADER)];
    IMAGE_NT_HEADERS64 nt;
    IMAGE_SECTION_HEADER sec[2];
    char pad2[0x200 - 0x50 - sizeof(IMAGE_NT_HEADERS64) - 2 * sizeof(IMAGE_SECTION_HEADER)];
    unsigned char text[0x200];
    struct bind_imp64 idata;
    char pad3[0x200 - sizeof(struct bind_imp64)];
};
#pragma pack(pop)

static void test_imagehlp_bind(HMODULE h)
{
    pfn_BindImageEx pBind = (pfn_BindImageEx)GetProcAddress(h, "BindImageEx");
    CHECK(pBind != NULL);
    if (!pBind) return;

    struct bind_pe64 pe;
    memset(&pe, 0, sizeof(pe));
    pe.dos.e_magic = IMAGE_DOS_SIGNATURE;
    pe.dos.e_lfanew = 0x50;
    pe.nt.Signature = IMAGE_NT_SIGNATURE;
    pe.nt.FileHeader.Machine = IMAGE_FILE_MACHINE_AMD64;
    pe.nt.FileHeader.NumberOfSections = 2;
    pe.nt.FileHeader.SizeOfOptionalHeader = sizeof(IMAGE_OPTIONAL_HEADER64);
    pe.nt.FileHeader.Characteristics = IMAGE_FILE_EXECUTABLE_IMAGE;
    pe.nt.OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR64_MAGIC;
    pe.nt.OptionalHeader.ImageBase = 0x140000000ULL;
    pe.nt.OptionalHeader.SizeOfImage = 0x4000;
    pe.nt.OptionalHeader.SizeOfHeaders = 0x200;
    pe.nt.OptionalHeader.NumberOfRvaAndSizes = 16;
    pe.nt.OptionalHeader.DataDirectory[1].VirtualAddress = 0x3000;
    pe.nt.OptionalHeader.DataDirectory[1].Size = sizeof(struct bind_imp64);
    memcpy(pe.sec[0].Name, ".text", 5);
    pe.sec[0].Misc.VirtualSize = 0x10;
    pe.sec[0].VirtualAddress = 0x1000;
    pe.sec[0].SizeOfRawData = 0x200;
    pe.sec[0].PointerToRawData = 0x200;
    memcpy(pe.sec[1].Name, ".idata", 6);
    pe.sec[1].Misc.VirtualSize = sizeof(struct bind_imp64);
    pe.sec[1].VirtualAddress = 0x3000;
    pe.sec[1].SizeOfRawData = 0x200;
    pe.sec[1].PointerToRawData = 0x400;
    pe.idata.descs[0].OriginalFirstThunk = 0x3000 + offsetof(struct bind_imp64, oft0);
    pe.idata.descs[0].Name = 0x3000 + offsetof(struct bind_imp64, dll0);
    pe.idata.descs[0].FirstThunk = 0x3000 + offsetof(struct bind_imp64, ft0);
    pe.idata.oft0[0].u1.AddressOfData = 0x3000 + offsetof(struct bind_imp64, ibn);
    pe.idata.ft0[0].u1.AddressOfData = 0x3000 + offsetof(struct bind_imp64, ibn);
    pe.idata.descs[1].OriginalFirstThunk = 0x3000 + offsetof(struct bind_imp64, oft1);
    pe.idata.descs[1].Name = 0x3000 + offsetof(struct bind_imp64, dll1);
    pe.idata.descs[1].FirstThunk = 0x3000 + offsetof(struct bind_imp64, ft1);
    pe.idata.oft1[0].u1.Ordinal = IMAGE_ORDINAL_FLAG64 | 280;
    pe.idata.ft1[0].u1.Ordinal = IMAGE_ORDINAL_FLAG64 | 280;
    strcpy(pe.idata.ibn.name, "ExitProcess");
    strcpy(pe.idata.dll0, "KERNEL32.DLL");
    strcpy(pe.idata.dll1, "SHLWAPI.DLL");

    char tmpdir[MAX_PATH], path[MAX_PATH], sysdir[MAX_PATH];
    GetTempPathA(MAX_PATH, tmpdir);
    GetSystemDirectoryA(sysdir, MAX_PATH);
    GetTempFileNameA(tmpdir, "ihb", 0, path);
    HANDLE f = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(f != INVALID_HANDLE_VALUE);
    if (f != INVALID_HANDLE_VALUE) {
        DWORD nw = 0;
        WriteFile(f, &pe, sizeof(pe), &nw, NULL);
        CloseHandle(f);
        g_bind_k32_mod = g_bind_shlwapi_mod = g_bind_exitproc = g_bind_ord117 = 0;
        g_bind_exitproc_va = g_bind_ord117_va = 0;
        CHECK(pBind(3 /* BIND_NO_BOUND_IMPORTS | BIND_NO_UPDATE */, path, sysdir, NULL, test_bind_cb));
        CHECK(g_bind_k32_mod == 1 && g_bind_shlwapi_mod == 1);
        CHECK(g_bind_exitproc == 1 && g_bind_exitproc_va != 0);
        CHECK(g_bind_ord117 == 1 && g_bind_ord117_va != 0);
        DeleteFileA(path);
    }
}

static void test_imagehlp(void)
{
    HMODULE h = LoadLibraryA("imagehlp.dll");
    CHECK(h != NULL);
    if (!h) return;
    pfn_ImageGetDigestStream pDigest = (pfn_ImageGetDigestStream)GetProcAddress(h, "ImageGetDigestStream");
    CHECK(pDigest != NULL);
    if (!pDigest) return;

    struct min_pe64 pe;
    memset(&pe, 0, sizeof(pe));
    pe.dos.e_magic = IMAGE_DOS_SIGNATURE;
    pe.dos.e_lfanew = 0x50;
    pe.nt.Signature = IMAGE_NT_SIGNATURE;
    pe.nt.FileHeader.Machine = IMAGE_FILE_MACHINE_AMD64;
    pe.nt.FileHeader.NumberOfSections = 2;
    pe.nt.FileHeader.SizeOfOptionalHeader = sizeof(IMAGE_OPTIONAL_HEADER64);
    pe.nt.FileHeader.Characteristics = IMAGE_FILE_EXECUTABLE_IMAGE;
    pe.nt.OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR64_MAGIC;
    pe.nt.OptionalHeader.SizeOfInitializedData = 0x400;
    pe.nt.OptionalHeader.SizeOfImage = 0x4000;
    pe.nt.OptionalHeader.SizeOfHeaders = 0x200;
    pe.nt.OptionalHeader.CheckSum = 0x12345678;
    pe.nt.OptionalHeader.NumberOfRvaAndSizes = 16;
    pe.nt.OptionalHeader.DataDirectory[1].VirtualAddress = 0x3000;
    pe.nt.OptionalHeader.DataDirectory[1].Size = sizeof(struct min_imp64);
    memcpy(pe.sec[0].Name, ".text", 5);
    pe.sec[0].Misc.VirtualSize = 0x10;
    pe.sec[0].VirtualAddress = 0x1000;
    pe.sec[0].SizeOfRawData = 0x200;
    pe.sec[0].PointerToRawData = 0x200;
    memcpy(pe.sec[1].Name, ".idata", 6);
    pe.sec[1].Misc.VirtualSize = sizeof(struct min_imp64);
    pe.sec[1].VirtualAddress = 0x3000;
    pe.sec[1].SizeOfRawData = 0x200;
    pe.sec[1].PointerToRawData = 0x400;
    pe.idata.descs[0].OriginalFirstThunk = 0x3000 + offsetof(struct min_imp64, oft);
    pe.idata.descs[0].Name = 0x3000 + offsetof(struct min_imp64, dll);
    pe.idata.descs[0].FirstThunk = 0x3000 + offsetof(struct min_imp64, ft);
    pe.idata.oft[0].u1.AddressOfData = 0x3000 + offsetof(struct min_imp64, ibn);
    pe.idata.ft[0].u1.AddressOfData = 0x3000 + offsetof(struct min_imp64, ibn);
    strcpy(pe.idata.ibn.name, "ExitProcess");
    strcpy(pe.idata.dll, "KERNEL32.DLL");

    char tmpdir[MAX_PATH], path[MAX_PATH];
    GetTempPathA(MAX_PATH, tmpdir);
    GetTempFileNameA(tmpdir, "ihd", 0, path);
    HANDLE f = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(f != INVALID_HANDLE_VALUE);
    if (f != INVALID_HANDLE_VALUE) {
        DWORD nw = 0;
        WriteFile(f, &pe, sizeof(pe), &nw, NULL);
        struct digest_rec r1 = {0}, r2 = {0};
        CHECK(pDigest(f, 0, digest_cb, &r1));
        CHECK(r1.count == 7 && r1.lens[0] == 0x50 && r1.lens[1] == sizeof(IMAGE_NT_HEADERS64) &&
              r1.lens[2] == sizeof(pe.sec) && r1.lens[3] == 0x200 && r1.lens[4] == 4);
        CHECK(pDigest(f, 4 /* CERT_PE_IMAGE_DIGEST_ALL_IMPORT_INFO */, digest_cb, &r2));
        CHECK(r2.count == 5 && r2.lens[0] == 0x50 && r2.lens[1] == sizeof(IMAGE_NT_HEADERS64) &&
              r2.lens[2] == sizeof(pe.sec) && r2.lens[3] == 0x200 && r2.lens[4] == 0x200);
        CloseHandle(f);
        DeleteFileA(path);
    }
    test_imagehlp_bind(h);
    FreeLibrary(h);
}

/* ================================================================== 4. cfgmgr32 + hid */
typedef DWORD CONFIGRET_;
typedef DWORD DEVINST_;
typedef struct { GUID fmtid; DWORD pid; } DEVPROPKEY_;
typedef CONFIGRET_ (WINAPI *pfn_CM_Locate_DevNodeW)(DEVINST_ *, LPCWSTR, ULONG);
typedef CONFIGRET_ (WINAPI *pfn_CM_Get_Device_Interface_ListW)(const GUID *, LPCWSTR, LPWSTR, ULONG, ULONG);
typedef CONFIGRET_ (WINAPI *pfn_CM_Get_Device_Interface_PropertyW)(LPCWSTR, const DEVPROPKEY_ *, DWORD *, BYTE *, ULONG *, ULONG);
typedef CONFIGRET_ (WINAPI *pfn_CM_Get_Class_Property_Keys)(const GUID *, DEVPROPKEY_ *, ULONG *, ULONG);
typedef CONFIGRET_ (WINAPI *pfn_CM_Get_Device_ID_ListW)(LPCWSTR, LPWSTR, ULONG, ULONG);
typedef CONFIGRET_ (WINAPI *pfn_CM_Open_DevNode_Key)(DEVINST_, DWORD, ULONG, DWORD, HKEY *, ULONG);
typedef LONG (WINAPI *pfn_NtQueryObject)(HANDLE, ULONG, PVOID, ULONG, PULONG);

static void test_cfgmgr32_and_hid(void)
{
    HMODULE hcm = LoadLibraryA("cfgmgr32.dll");
    CHECK(hcm != NULL);
    if (!hcm) return;
    pfn_CM_Locate_DevNodeW pLoc = (pfn_CM_Locate_DevNodeW)GetProcAddress(hcm, "CM_Locate_DevNodeW");
    pfn_CM_Get_Device_Interface_ListW pIfList = (pfn_CM_Get_Device_Interface_ListW)GetProcAddress(hcm, "CM_Get_Device_Interface_ListW");
    pfn_CM_Get_Device_Interface_PropertyW pIfProp = (pfn_CM_Get_Device_Interface_PropertyW)GetProcAddress(hcm, "CM_Get_Device_Interface_PropertyW");
    pfn_CM_Get_Class_Property_Keys pClsKeys = (pfn_CM_Get_Class_Property_Keys)GetProcAddress(hcm, "CM_Get_Class_Property_Keys");
    pfn_CM_Get_Device_ID_ListW pIdList = (pfn_CM_Get_Device_ID_ListW)GetProcAddress(hcm, "CM_Get_Device_ID_ListW");
    pfn_CM_Open_DevNode_Key pOpenKey = (pfn_CM_Open_DevNode_Key)GetProcAddress(hcm, "CM_Open_DevNode_Key");
    CHECK(pLoc && pIfList && pIfProp && pClsKeys && pIdList && pOpenKey);
    if (!pLoc || !pIfList || !pIfProp || !pClsKeys || !pIdList || !pOpenKey) return;

    static const GUID guid_hid_iface = { 0x4d1e55b2, 0xf16f, 0x11cf, { 0x88, 0xcb, 0x00, 0x11, 0x11, 0x00, 0x00, 0x30 } };
    static const GUID guid_hid_class = { 0x745a17a0, 0x74d3, 0x11d0, { 0xb6, 0xfe, 0x00, 0xa0, 0xc9, 0x0f, 0x57, 0xda } };
    static const DEVPROPKEY_ pkey_inst = { { 0x78c34fc8, 0x104a, 0x4aca, { 0x9e, 0xa4, 0x52, 0x4d, 0x52, 0x99, 0x6e, 0x57 } }, 256 };

    /* 1. Lazy monotonic DEVINST handles: root=1, first located HID node=2 */
    DEVINST_ root = 0, node = 0, node2 = 0;
    CHECK(pLoc(&root, NULL, 0) == 0 && root == 1);
    WCHAR ifaces[4096] = {0};
    CHECK(pIfList(&guid_hid_iface, NULL, ifaces, 4096, 0 /* PRESENT */) == 0);
    CHECK(ifaces[0] != 0);
    if (ifaces[0]) {
        WCHAR inst[256] = {0};
        DWORD ptype = 0;
        ULONG psz = sizeof(inst);
        CHECK(pIfProp(ifaces, &pkey_inst, &ptype, (BYTE *)inst, &psz, 0) == 0);
        CHECK(pLoc(&node, inst, 0) == 0 && node == 2);
        CHECK(pLoc(&node2, inst, 0) == 0 && node2 == 2);

        /* 2. CM_Open_DevNode_Key with CM_REGISTRY_CONFIG uses Hardware Profiles\0001 */
        HKEY hk = NULL;
        CHECK(pOpenKey(node, KEY_QUERY_VALUE, 0, 0 /* RegDisposition_OpenAlways */, &hk, 0x200 /* CM_REGISTRY_CONFIG */) == 0 && hk != NULL);
        if (hk) {
            pfn_NtQueryObject pNq = (pfn_NtQueryObject)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtQueryObject");
            if (pNq) {
                BYTE buf[1024];
                ULONG retlen = 0;
                memset(buf, 0, sizeof(buf));
                if (pNq(hk, 1 /* ObjectNameInformation */, buf, sizeof(buf), &retlen) == 0) {
                    struct { USHORT Len; USHORT MaxLen; WCHAR *Buf; } *us = (void *)buf;
                    CHECK(us->Buf && wcsstr(us->Buf, L"Hardware Profiles\\0001\\") != NULL);
                }
            }
            RegCloseKey(hk);
        }

        /* 3. HID CreateFile on synthetic present device returns ERROR_ACCESS_DENIED (not FILE_NOT_FOUND) */
        SetLastError(0);
        HANDLE hf = CreateFileW(ifaces, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        if (hf != INVALID_HANDLE_VALUE) {
            CloseHandle(hf);
        } else {
            CHECK(GetLastError() == ERROR_ACCESS_DENIED);
        }
    }
    SetLastError(0);
    HANDLE hbad = CreateFileW(L"\\\\?\\hid#vid_dead&pid_beef#99#{4d1e55b2-f16f-11cf-88cb-001111000030}",
                              GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(hbad == INVALID_HANDLE_VALUE && GetLastError() == ERROR_FILE_NOT_FOUND);

    /* 4. CM_Get_Class_Property_Keys(GUID_DEVCLASS_HIDCLASS) returns 9 keys in Win11 order */
    DEVPROPKEY_ keys[32];
    ULONG kcnt = 32;
    CHECK(pClsKeys(&guid_hid_class, keys, &kcnt, 0) == 0 && kcnt == 9);
    CHECK(keys[0].pid == 3 && keys[1].pid == 2 && keys[2].pid == 25 &&
          keys[3].pid == 7 && keys[4].pid == 12 && keys[5].pid == 10);

    /* 5. HID device IDs have lowercase instance IDs */
    WCHAR ids[4096] = {0};
    CHECK(pIdList(L"HID", ids, 4096, 1 /* CM_GETIDLIST_FILTER_ENUMERATOR */) == 0);
    for (WCHAR *p = ids; *p; p += wcslen(p) + 1) {
        WCHAR *last = wcsrchr(p, L'\\');
        if (last) {
            int has_upper = 0;
            for (WCHAR *q = last + 1; *q; q++) if (*q >= L'A' && *q <= L'Z') has_upper = 1;
            CHECK(!has_upper);
        }
    }
    FreeLibrary(hcm);
}

/* ================================================================== 5. cmd */
static DWORD run_cmd_capture(const char *cmdline, char *out_buf, DWORD out_cap, DWORD *out_len,
                             char *err_buf, DWORD err_cap, DWORD *err_len)
{
    SECURITY_ATTRIBUTES sa = { sizeof(sa), NULL, TRUE };
    HANDLE o_r = NULL, o_w = NULL, e_r = NULL, e_w = NULL;
    CreatePipe(&o_r, &o_w, &sa, 0);
    CreatePipe(&e_r, &e_w, &sa, 0);
    SetHandleInformation(o_r, HANDLE_FLAG_INHERIT, 0);
    SetHandleInformation(e_r, HANDLE_FLAG_INHERIT, 0);

    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    memset(&pi, 0, sizeof(pi));
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
    si.hStdOutput = o_w;
    si.hStdError = e_w;

    char cmd[512];
    strncpy(cmd, cmdline, sizeof(cmd) - 1);
    cmd[sizeof(cmd) - 1] = 0;
    BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi);
    CloseHandle(o_w);
    CloseHandle(e_w);
    *out_len = *err_len = 0;
    if (!ok) {
        CloseHandle(o_r);
        CloseHandle(e_r);
        return (DWORD)-1;
    }
    DWORD nr = 0;
    while (*out_len + 1 < out_cap && ReadFile(o_r, out_buf + *out_len, out_cap - 1 - *out_len, &nr, NULL) && nr)
        *out_len += nr;
    out_buf[*out_len] = 0;
    while (*err_len + 1 < err_cap && ReadFile(e_r, err_buf + *err_len, err_cap - 1 - *err_len, &nr, NULL) && nr)
        *err_len += nr;
    err_buf[*err_len] = 0;
    WaitForSingleObject(pi.hProcess, 10000);
    DWORD code = (DWORD)-1;
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    CloseHandle(o_r);
    CloseHandle(e_r);
    return code;
}

static void test_cmd(void)
{
    char ob[4096], eb[4096];
    DWORD ol = 0, el = 0;

    /* dir /* -> exit 1, 0 stdout, >0 stderr */
    DWORD rc = run_cmd_capture("cmd.exe /c dir /*", ob, sizeof(ob), &ol, eb, sizeof(eb), &el);
    CHECK(rc == 1 && ol == 0 && el > 0);

    /* dir /? -> exit 1, >0 stdout, 0 stderr */
    rc = run_cmd_capture("cmd.exe /c dir /?", ob, sizeof(ob), &ol, eb, sizeof(eb), &el);
    CHECK(rc == 1 && ol > 0 && el == 0);

    /* cmd.exe /c echo text\r\n -> exit 0 */
    rc = run_cmd_capture("cmd.exe /c echo text\r\n", ob, sizeof(ob), &ol, eb, sizeof(eb), &el);
    CHECK(rc == 0 && strstr(ob, "text") != NULL && el == 0);

    /* batch labels with trailing &&, >, leading @/spaces, and goto :label:ignored */
    char tmpdir[MAX_PATH], bat[MAX_PATH];
    GetTempPathA(MAX_PATH, tmpdir);
    snprintf(bat, sizeof(bat), "%s\\w1434_goto.bat", tmpdir);
    HANDLE f = CreateFileA(bat, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(f != INVALID_HANDLE_VALUE);
    if (f != INVALID_HANDLE_VALUE) {
        static const char script[] =
            "@echo off\r\n"
            "goto dest5\r\n"
            "echo BAD1\r\n"
            ":dest5&& echo BAD2\r\n"
            "echo OK5\r\n"
            "goto dest9\r\n"
            "echo BAD3\r\n"
            "@   :   dest9>rubbish.tmp\r\n"
            "echo OK9\r\n"
            "goto :dest10:ignored\r\n"
            "echo BAD4\r\n"
            ":dest10:also_ignored\r\n"
            "echo OK10\r\n";
        DWORD nw = 0;
        WriteFile(f, script, (DWORD)(sizeof(script) - 1), &nw, NULL);
        CloseHandle(f);
        char cl[512];
        snprintf(cl, sizeof(cl), "cmd.exe /c \"%s\"", bat);
        rc = run_cmd_capture(cl, ob, sizeof(ob), &ol, eb, sizeof(eb), &el);
        CHECK(rc == 0);
        CHECK(strstr(ob, "OK5") && strstr(ob, "OK9") && strstr(ob, "OK10") && !strstr(ob, "BAD"));
        DeleteFileA(bat);
    }

    /* start /b /wait /d <dir> propagates working directory */
    char subdir[MAX_PATH];
    snprintf(subdir, sizeof(subdir), "%s\\w1434_startd", tmpdir);
    CreateDirectoryA(subdir, NULL);
    char dcmd[512];
    snprintf(dcmd, sizeof(dcmd), "cmd.exe /c start /b /wait /d \"%s\" cmd.exe /c cd", subdir);
    rc = run_cmd_capture(dcmd, ob, sizeof(ob), &ol, eb, sizeof(eb), &el);
    CHECK(rc == 0 && strstr(ob, "w1434_startd") != NULL);
    RemoveDirectoryA(subdir);

    /* cmd.exe console output mode management: /c cls, external child, start /b /wait */
    fflush(stdout);
    HANDLE saved_in = GetStdHandle(STD_INPUT_HANDLE);
    HANDLE saved_out = GetStdHandle(STD_OUTPUT_HANDLE);
    HANDLE saved_err = GetStdHandle(STD_ERROR_HANDLE);
    FreeConsole();
    if (AllocConsole()) {
        HANDLE con = CreateFileA("CONOUT$", GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, 0);
        CHECK(con != INVALID_HANDLE_VALUE);
        if (con != INVALID_HANDLE_VALUE) {
            HANDLE con_dup = NULL;
            DWORD mode = 0;
            CHECK(DuplicateHandle(GetCurrentProcess(), con, GetCurrentProcess(), &con_dup, 0, TRUE, DUPLICATE_SAME_ACCESS));
            if (con_dup) {
                char self_exe[MAX_PATH];
                GetModuleFileNameA(NULL, self_exe, MAX_PATH);
                STARTUPINFOA si;
                PROCESS_INFORMATION pi;
                char cmd[512];
                DWORD code = 0;

                /* 1. cmd /c cls enables 0x7 */
                CHECK(SetConsoleMode(con, ENABLE_PROCESSED_OUTPUT));
                memset(&si, 0, sizeof(si));
                si.cb = sizeof(si);
                si.dwFlags = STARTF_USESTDHANDLES;
                si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
                si.hStdOutput = con_dup;
                si.hStdError = saved_err;
                strcpy(cmd, "cmd.exe /c cls");
                CHECK(CreateProcessA(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi));
                if (pi.hProcess) {
                    WaitForSingleObject(pi.hProcess, 10000);
                    CloseHandle(pi.hProcess);
                    CloseHandle(pi.hThread);
                }
                CHECK(GetConsoleMode(con, &mode) && mode == 0x7);

                /* 2. External child receives original mode (0x1), sets 0x2, cmd restores 0x7 */
                CHECK(SetConsoleMode(con, ENABLE_PROCESSED_OUTPUT));
                memset(&pi, 0, sizeof(pi));
                snprintf(cmd, sizeof(cmd), "cmd.exe /c \"%s\" con_child", self_exe);
                CHECK(CreateProcessA(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi));
                if (pi.hProcess) {
                    WaitForSingleObject(pi.hProcess, 10000);
                    GetExitCodeProcess(pi.hProcess, &code);
                    CHECK(code == 0);
                    CloseHandle(pi.hProcess);
                    CloseHandle(pi.hThread);
                }
                CHECK(GetConsoleMode(con, &mode) && mode == 0x7);

                /* 3. start /b /wait child receives 0x7, sets 0x2, cmd restores 0x7 */
                CHECK(SetConsoleMode(con, ENABLE_PROCESSED_OUTPUT));
                memset(&pi, 0, sizeof(pi));
                snprintf(cmd, sizeof(cmd), "cmd.exe /c start /b /wait \"%s\" con_start", self_exe);
                CHECK(CreateProcessA(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi));
                if (pi.hProcess) {
                    WaitForSingleObject(pi.hProcess, 10000);
                    GetExitCodeProcess(pi.hProcess, &code);
                    CHECK(code == 0);
                    CloseHandle(pi.hProcess);
                    CloseHandle(pi.hThread);
                }
                CHECK(GetConsoleMode(con, &mode) && mode == 0x7);
                CloseHandle(con_dup);
            }
            CloseHandle(con);
        }
        FreeConsole();
    }
    SetStdHandle(STD_INPUT_HANDLE, saved_in);
    SetStdHandle(STD_OUTPUT_HANDLE, saved_out);
    SetStdHandle(STD_ERROR_HANDLE, saved_err);
}

int main(int argc, char **argv)
{
    if (argc >= 2 && (!strcmp(argv[1], "con_child") || !strcmp(argv[1], "con_start"))) {
        HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE);
        DWORD mode = 0;
        DWORD want = !strcmp(argv[1], "con_start") ? 0x7u : 0x1u;
        if (!GetConsoleMode(h, &mode) || mode != want) return 2;
        if (!SetConsoleMode(h, ENABLE_WRAP_AT_EOL_OUTPUT)) return 3;
        return 0;
    }
    test_compstui();
    test_serialui();
    test_imagehlp();
    test_cfgmgr32_and_hid();
    test_cmd();
    printf("test_conf_dev_dbg_cmd_1434: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) printf("TEST_CONF_DEV_DBG_CMD_1434 OK\n");
    return g_fail ? 1 : 0;
}
