/* Wave 983: Sweep Pack 23 Win11 10.0.26100 behavioral parity regression test */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <shlobj.h>
#include <commctrl.h>
#include <oleauto.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

static int g_fail;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { printf("FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); g_fail++; } \
} while (0)

static void *gpa(const char *dll, const char *fn)
{
    HMODULE m = LoadLibraryA(dll);
    return m ? (void *)(uintptr_t)GetProcAddress(m, fn) : NULL;
}

static void test_shell_pidl(void)
{
    WCHAR dir[MAX_PATH], file[MAX_PATH];
    GetTempPathW(MAX_PATH, dir);
    swprintf(file, MAX_PATH, L"%swave983_probe_%lu.txt", dir, (unsigned long)GetCurrentProcessId());
    HANDLE h = CreateFileW(file, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "CreateFileW");
    if (h != INVALID_HANDLE_VALUE) CloseHandle(h);

    IShellFolder *desk = NULL;
    CHECK(SHGetDesktopFolder(&desk) == S_OK && desk != NULL, "SHGetDesktopFolder");
    if (desk) {
        LPITEMIDLIST pidl_f = NULL;
        CHECK(IShellFolder_ParseDisplayName(desk, NULL, NULL, file, NULL, &pidl_f, NULL) == S_OK && pidl_f != NULL,
              "ParseDisplayName(file)");
        if (pidl_f) {
            ULONG rf = SFGAO_FILESYSTEM | SFGAO_FOLDER;
            CHECK(IShellFolder_GetAttributesOf(desk, 1, (LPCITEMIDLIST *)&pidl_f, &rf) == S_OK,
                  "Desktop->GetAttributesOf(file)");
            CHECK((rf & SFGAO_FILESYSTEM) == 0 && (rf & SFGAO_FOLDER) != 0,
                  "Desktop->GetAttributesOf multi-level file -> MyComputer attrs (rf=0x%lx)", (unsigned long)rf);
            CoTaskMemFree(pidl_f);
        }
        IShellFolder_Release(desk);
    }

    typedef LPITEMIDLIST (WINAPI *fn_ilcr)(LPCWSTR);
    typedef BOOL (WINAPI *fn_ileq)(LPCITEMIDLIST, LPCITEMIDLIST);
    typedef BOOL (WINAPI *fn_ilpar)(LPCITEMIDLIST, LPCITEMIDLIST, BOOL);
    typedef void (WINAPI *fn_ilfree)(LPITEMIDLIST);
    fn_ilcr pCr = (fn_ilcr)gpa("shell32.dll", "ILCreateFromPathW");
    fn_ileq pEq = (fn_ileq)gpa("shell32.dll", "ILIsEqual");
    fn_ilpar pPar = (fn_ilpar)gpa("shell32.dll", "ILIsParent");
    fn_ilfree pFree = (fn_ilfree)gpa("shell32.dll", "ILFree");
    CHECK(pCr && pEq && pPar && pFree, "PIDL exports");
    if (pCr && pEq && pPar && pFree) {
        SetLastError(0x55AA1234u);
        LPITEMIDLIST pe = pCr(L"");
        DWORD gle = GetLastError();
        CHECK(pe != NULL && gle == 0, "ILCreateFromPathW(L\"\") pe=%p gle=0x%lx", (void *)pe, (unsigned long)gle);
        if (pe) pFree(pe);

        LPITEMIDLIST pf = pCr(file);
        CHECK(pf != NULL, "ILCreateFromPathW(file)");
        if (pf) {
            SetLastError(0x55AA1234u);
            BOOL eq = pEq(NULL, pf);
            gle = GetLastError();
            CHECK(!eq && gle == 0, "ILIsEqual(NULL, valid) -> 0 + GLE=0 (gle=0x%lx)", (unsigned long)gle);

            CHECK(pPar(pf, pf, FALSE) == TRUE, "ILIsParent(p, p, FALSE) -> TRUE");
            CHECK(pPar(pf, pf, TRUE) == FALSE, "ILIsParent(p, p, TRUE) -> FALSE");
            pFree(pf);
        }
    }
    DeleteFileW(file);
}

static void test_msimg_oleacc(void)
{
    typedef BOOL (WINAPI *fn_trans)(HDC, int, int, int, int, HDC, int, int, int, int, UINT);
    fn_trans pTrans = (fn_trans)gpa("msimg32.dll", "TransparentBlt");
    CHECK(pTrans != NULL, "TransparentBlt");
    if (pTrans) {
        HDC dc = CreateCompatibleDC(NULL);
        SetLastError(0x55AA1234u);
        CHECK(!pTrans(NULL, 0, 0, 4, 4, dc, 0, 0, 4, 4, 0) && GetLastError() == ERROR_INVALID_HANDLE,
              "TransparentBlt NULL dst -> ERROR_INVALID_HANDLE");
        SetLastError(0x55AA1234u);
        CHECK(!pTrans(dc, 0, 0, 4, 4, NULL, 0, 0, 4, 4, 0) && GetLastError() == 0x55AA1234u,
              "TransparentBlt NULL src -> GLE unchanged (0x%lx)", (unsigned long)GetLastError());
        DeleteDC(dc);
    }

    typedef UINT (WINAPI *fn_rolew)(DWORD, LPWSTR, UINT);
    fn_rolew pRoleW = (fn_rolew)gpa("oleacc.dll", "GetRoleTextW");
    CHECK(pRoleW != NULL, "GetRoleTextW");
    if (pRoleW) {
        WCHAR buf[64];
        CHECK(pRoleW(42, buf, 64) == 13 && wcscmp(buf, L"editable text") == 0, "ROLE_SYSTEM_TEXT='%ls'", buf);
        CHECK(pRoleW(44, buf, 64) == 9 && wcscmp(buf, L"check box") == 0, "ROLE_SYSTEM_CHECKBUTTON='%ls'", buf);
        CHECK(pRoleW(41, buf, 64) == 4 && wcscmp(buf, L"text") == 0, "ROLE_SYSTEM_STATICTEXT='%ls'", buf);
    }
}

static void test_comdlg_winspool_iml(void)
{
    typedef short (WINAPI *fn_gftw)(LPCWSTR, LPWSTR, WORD);
    typedef short (WINAPI *fn_gfta)(LPCSTR, LPSTR, WORD);
    fn_gftw pW = (fn_gftw)gpa("comdlg32.dll", "GetFileTitleW");
    fn_gfta pA = (fn_gfta)gpa("comdlg32.dll", "GetFileTitleA");
    CHECK(pW && pA, "GetFileTitle exports");
    if (pW && pA) {
        WCHAR wb[64]; char ab[64];
        CHECK(pW(L"C:\\dir\\sub\\hello.txt", wb, 64) == 0 && wcscmp(wb, L"hello") == 0, "gftw.path='%ls'", wb);
        CHECK(pW(L"plain.dat", wb, 64) == 0 && wcscmp(wb, L"plain.dat") == 0, "gftw.bare='%ls'", wb);
        CHECK(pW(L"C:\\dir\\hello.txt", wb, 0) == 6, "gftw.size0=%d", (int)pW(L"C:\\dir\\hello.txt", wb, 0));
        CHECK(pW(L"C:\\dir\\hello.txt", wb, 4) == 6, "gftw.tiny4");
        CHECK(pW(L"C:\\dir\\bad*name?.txt", wb, 64) == 0, "gftw.wild");
        CHECK(pW(L"C:\\dir\\", wb, 64) == 0, "gftw.trail_bs");
        SetLastError(0x55AA1234u);
        CHECK(pW(NULL, wb, 64) == -10 && GetLastError() == 0x55AA1234u, "gftw.null_in");
        SetLastError(0x55AA1234u);
        CHECK(pW(L"C:\\a.txt", NULL, 64) == 2 && GetLastError() == 0, "gftw.null_out");

        CHECK(pA("C:\\dir\\hello.txt", ab, 64) == 0 && strcmp(ab, "hello") == 0, "gfta.path='%s'", ab);
        CHECK(pA("C:\\dir\\hello.txt", ab, 0) == 10, "gfta.size0");
        CHECK(pA("C:\\dir\\hello.txt", ab, 4) == 10, "gfta.tiny4");
        CHECK(pA("C:\\a*b.txt", ab, 64) == 0, "gfta.wild");
        SetLastError(0x55AA1234u);
        CHECK(pA(NULL, ab, 64) == -10 && GetLastError() == 0x55AA1234u, "gfta.null_in");
    }

    typedef BOOL (WINAPI *fn_enump)(DWORD, LPWSTR, DWORD, LPBYTE, DWORD, LPDWORD, LPDWORD);
    fn_enump pEnum = (fn_enump)gpa("winspool.drv", "EnumPrintersW");
    CHECK(pEnum != NULL, "EnumPrintersW");
    if (pEnum) {
        DWORD need = 0, retc = 0;
        SetLastError(0x55AA1234u);
        CHECK(pEnum(0, NULL, 2, NULL, 0, &need, &retc) && GetLastError() == 0,
              "EnumPrintersW(0) -> TRUE + GLE=0 (0x%lx)", (unsigned long)GetLastError());
        SetLastError(0x55AA1234u);
        CHECK(!pEnum(2, NULL, 2, NULL, 0, NULL, &retc) && GetLastError() == ERROR_INVALID_PARAMETER,
              "EnumPrintersW NULL need -> ERROR_INVALID_PARAMETER (0x%lx)", (unsigned long)GetLastError());
        SetLastError(0x55AA1234u);
        CHECK(!pEnum(2, NULL, 2, NULL, 0, &need, NULL) && GetLastError() == ERROR_INVALID_PARAMETER,
              "EnumPrintersW NULL ret -> ERROR_INVALID_PARAMETER (0x%lx)", (unsigned long)GetLastError());
    }

    HIMAGELIST himl = ImageList_Create(16, 16, ILC_COLOR32 | ILC_MASK, 4, 4);
    CHECK(himl != NULL, "ImageList_Create");
    if (himl) {
        CHECK(ImageList_SetIconSize(himl, 0, 16) == TRUE, "ImageList_SetIconSize(0, 16) -> TRUE");
        int cx = -1, cy = -1;
        CHECK(ImageList_GetIconSize(himl, &cx, &cy) && cx == 0 && cy == 16, "GetIconSize=%dx%d", cx, cy);
        CHECK(ImageList_SetIconSize(himl, -1, 16) == FALSE, "ImageList_SetIconSize(-1, 16) -> FALSE");
        ImageList_Destroy(himl);
    }
}

static void test_oleaut(void)
{
    SAFEARRAYBOUND bnd = { 0, 0 };
    SAFEARRAY *sa = SafeArrayCreate(VT_UI1, 1, &bnd);
    CHECK(sa != NULL, "SafeArrayCreate(VT_UI1, 0)");
    if (sa) {
        BSTR b = (BSTR)(uintptr_t)0xdead;
        CHECK(BstrFromVector(sa, &b) == S_OK && b == NULL, "BstrFromVector(empty) -> S_OK + NULL");
        SafeArrayDestroy(sa);
    }
    BSTR b = (BSTR)(uintptr_t)0xdead;
    CHECK(BstrFromVector(NULL, &b) == S_OK && b == NULL, "BstrFromVector(NULL) -> S_OK + NULL");

    BYTE tok[8];
    int actual = 0;
    WCHAR fmt[] = L"#,##0.00";
    HRESULT hr = VarTokenizeFormatString(fmt, tok, 2, 0, 0, 0x0409, &actual);
    CHECK(hr == (HRESULT)0x80020013u && actual > 2,
          "VarTokenizeFormatString tiny -> DISP_E_BUFFERTOOSMALL (hr=0x%08lx act=%d)", (unsigned long)hr, actual);

    VARIANT v;
    VariantInit(&v);
    BSTR out = (BSTR)(uintptr_t)0xdead;
    CHECK(VarFormatNumber(&v, 0, -1, 0, 0, 0, &out) == S_OK && out == NULL, "VarFormatNumber(VT_EMPTY) -> NULL");
    out = (BSTR)(uintptr_t)0xdead;
    CHECK(VarFormatPercent(&v, 0, -1, 0, 0, 0, &out) == S_OK && out == NULL, "VarFormatPercent(VT_EMPTY) -> NULL");
    out = (BSTR)(uintptr_t)0xdead;
    CHECK(VarFormatCurrency(&v, 0, -1, 0, 0, 0, &out) == S_OK && out == NULL, "VarFormatCurrency(VT_EMPTY) -> NULL");
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    test_shell_pidl();
    test_msimg_oleacc();
    test_comdlg_winspool_iml();
    test_oleaut();
    CoUninitialize();
    if (g_fail) {
        printf("WAVE_983 FAIL (%d)\n", g_fail);
        return 1;
    }
    printf("WAVE_983 OK\n");
    return 0;
}
