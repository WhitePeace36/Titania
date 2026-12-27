/* Regression tests for Sweep-120 Wave D (S120-OPEN-4, 5, 15), Sweep-121 S121-OPEN-9,
 * SIB-DISP-BYREF-8 (RichEdit TOM VT_BYREF), and outlined VBScript SAFEARRAY helpers. */
#define COBJMACROS
#define CINTERFACE
#include <windows.h>
#include <shellapi.h>
#include <ole2.h>
#include <oleauto.h>
#include <oaidl.h>
#include <stdio.h>
#include <string.h>
#include <math.h>

static int g_pass, g_fail;
#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); } \
} while (0)

typedef HRESULT (WINAPI *pCoGetApartmentType_t)(int *, int *);

static HRESULT disp_get_id(IDispatch *d, LPCOLESTR name, DISPID *out)
{
    LPOLESTR nm = (LPOLESTR)name;
    return IDispatch_GetIDsOfNames(d, &IID_NULL, &nm, 1, 0x409, out);
}

static HRESULT disp_put(IDispatch *d, DISPID id, VARIANT *arg)
{
    DISPID pid = DISPID_PROPERTYPUT;
    DISPPARAMS dp = { arg, &pid, 1, 1 };
    return IDispatch_Invoke(d, id, &IID_NULL, 0x409, DISPATCH_PROPERTYPUT, &dp, NULL, NULL, NULL);
}

static HRESULT disp_get(IDispatch *d, DISPID id, VARIANT *res)
{
    DISPPARAMS dp = { NULL, NULL, 0, 0 };
    VariantInit(res);
    return IDispatch_Invoke(d, id, &IID_NULL, 0x409, DISPATCH_PROPERTYGET, &dp, res, NULL, NULL);
}

/* S120-OPEN-4 (App Paths + Path injection) + S120-OPEN-15 (ShellExecuteEx implicit process MTA) */
static void test_shell_app_paths_and_mta(void)
{
    HMODULE ole32 = LoadLibraryA("ole32.dll");
    pCoGetApartmentType_t pGetApt = ole32 ? (pCoGetApartmentType_t)(void *)GetProcAddress(ole32, "CoGetApartmentType") : NULL;
    CHECK(pGetApt != NULL, "CoGetApartmentType present");

    /* Before ShellExecuteExW and before CoInitializeEx: thread has no COM apartment */
    int apt = -1, qual = -1;
    HRESULT hr0 = pGetApt ? pGetApt(&apt, &qual) : E_FAIL;
    CHECK(hr0 == CO_E_NOTINITIALIZED, "pre-ShellExecuteEx CoGetApartmentType=0x%08lx", (unsigned long)hr0);

    WCHAR self[MAX_PATH] = { 0 }, tmpdir[MAX_PATH] = { 0 }, out1[MAX_PATH] = { 0 }, out2[MAX_PATH] = { 0 };
    GetModuleFileNameW(NULL, self, MAX_PATH);
    GetTempPathW(MAX_PATH, tmpdir);
    wsprintfW(out1, L"%stt_s120d_out1_%lu.txt", tmpdir, (unsigned long)GetCurrentProcessId());
    wsprintfW(out2, L"%stt_s120d_out2_%lu.txt", tmpdir, (unsigned long)GetCurrentProcessId());
    DeleteFileW(out1);
    DeleteFileW(out2);

    static const WCHAR kLmKey[] = L"Software\\Microsoft\\Windows\\CurrentVersion\\App Paths\\tt_s120d_app.exe";
    static const WCHAR kCuKey[] = L"Software\\Microsoft\\Windows\\CurrentVersion\\App Paths\\tt_s120d_cu.exe";
    static const WCHAR kPrivDir[] = L"C:\\tt_s120d_priv_dll_dir";
    WCHAR quoted[MAX_PATH + 8];
    wsprintfW(quoted, L"\"%s\"", self);

    HKEY hk = NULL;
    LONG rc = RegCreateKeyExW(HKEY_LOCAL_MACHINE, kLmKey, 0, NULL, 0, KEY_WRITE, NULL, &hk, NULL);
    CHECK(rc == 0 && hk, "RegCreateKeyExW HKLM App Paths rc=%ld", rc);
    if (hk) {
        RegSetValueExW(hk, NULL, 0, REG_SZ, (const BYTE *)quoted, (DWORD)((lstrlenW(quoted) + 1) * sizeof(WCHAR)));
        RegSetValueExW(hk, L"Path", 0, REG_SZ, (const BYTE *)kPrivDir, (DWORD)((lstrlenW(kPrivDir) + 1) * sizeof(WCHAR)));
        RegCloseKey(hk);
    }
    hk = NULL;
    rc = RegCreateKeyExW(HKEY_CURRENT_USER, kCuKey, 0, NULL, 0, KEY_WRITE, NULL, &hk, NULL);
    CHECK(rc == 0 && hk, "RegCreateKeyExW HKCU App Paths rc=%ld", rc);
    if (hk) {
        RegSetValueExW(hk, NULL, 0, REG_SZ, (const BYTE *)self, (DWORD)((lstrlenW(self) + 1) * sizeof(WCHAR)));
        RegCloseKey(hk);
    }

    /* With .exe suffix */
    WCHAR par1[MAX_PATH + 32];
    wsprintfW(par1, L"--app-path-child \"%s\"", out1);
    SHELLEXECUTEINFOW se = { 0 };
    se.cbSize = sizeof(se);
    se.fMask = SEE_MASK_NOCLOSEPROCESS;
    se.lpFile = L"tt_s120d_app.exe";
    se.lpParameters = par1;
    se.nShow = SW_HIDE;
    SetLastError(0x1337);
    BOOL ok = ShellExecuteExW(&se);
    DWORD gle = GetLastError();
    CHECK(ok && gle == 0 && se.hProcess, "HKLM App Paths with .exe ok=%d gle=%lu", (int)ok, (unsigned long)gle);
    if (se.hProcess) {
        WaitForSingleObject(se.hProcess, 10000);
        CloseHandle(se.hProcess);
    }
    HANDLE hf = CreateFileW(out1, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "child 1 wrote output");
    if (hf != INVALID_HANDLE_VALUE) {
        char buf[512] = { 0 };
        DWORD got = 0;
        ReadFile(hf, buf, sizeof(buf) - 1, &got, NULL);
        CloseHandle(hf);
        CHECK(strstr(buf, "C:\\tt_s120d_priv_dll_dir") != NULL, "child PATH contains App Paths Path: '%s'", buf);
    }

    /* Without .exe suffix */
    WCHAR par2[MAX_PATH + 32];
    wsprintfW(par2, L"--app-path-child \"%s\"", out2);
    memset(&se, 0, sizeof(se));
    se.cbSize = sizeof(se);
    se.fMask = SEE_MASK_NOCLOSEPROCESS;
    se.lpFile = L"tt_s120d_app";
    se.lpParameters = par2;
    se.nShow = SW_HIDE;
    SetLastError(0x1337);
    ok = ShellExecuteExW(&se);
    gle = GetLastError();
    CHECK(ok && gle == 0 && se.hProcess, "HKLM App Paths without .exe ok=%d gle=%lu", (int)ok, (unsigned long)gle);
    if (se.hProcess) {
        WaitForSingleObject(se.hProcess, 10000);
        CloseHandle(se.hProcess);
    }
    CHECK(GetFileAttributesW(out2) != INVALID_FILE_ATTRIBUTES, "child 2 ran via no-ext App Paths");

    /* Elevated process skips HKCU App Paths (Win11 26100 S120-GSA-19 parity) */
    memset(&se, 0, sizeof(se));
    se.cbSize = sizeof(se);
    se.lpFile = L"tt_s120d_cu.exe";
    se.nShow = SW_HIDE;
    SetLastError(0);
    ok = ShellExecuteExW(&se);
    gle = GetLastError();
    CHECK(!ok && gle == ERROR_FILE_NOT_FOUND, "elevated HKCU App Paths skipped ok=%d gle=%lu", (int)ok, (unsigned long)gle);

    RegDeleteKeyW(HKEY_LOCAL_MACHINE, kLmKey);
    RegDeleteKeyW(HKEY_CURRENT_USER, kCuKey);
    DeleteFileW(out1);
    DeleteFileW(out2);

    /* S120-OPEN-15: After ShellExecuteExW succeeded, implicit process MTA is alive */
    apt = -1; qual = -1;
    HRESULT hr1 = pGetApt ? pGetApt(&apt, &qual) : E_FAIL;
    CHECK(hr1 == S_OK && apt == 1 /* APTTYPE_MTA */ && qual == 1 /* APTTYPEQUALIFIER_IMPLICIT_MTA */,
          "post-ShellExecuteEx CoGetApartmentType hr=0x%08lx apt=%d qual=%d", (unsigned long)hr1, apt, qual);

    /* Calling thread can still initialize STA cleanly */
    HRESULT hsta = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(hsta == S_OK, "CoInitializeEx(STA) after ShellExecuteEx hr=0x%08lx", (unsigned long)hsta);
    if (SUCCEEDED(hsta)) CoUninitialize();
}

/* S120-OPEN-5 (VT_I8 <-> VT_UI8 bit-copy) + S121-OPEN-9 (SysReAllocStringLen NULL preserve) */
static void test_oleaut_parity(void)
{
    VARIANT src, dst;
    VariantInit(&src); VariantInit(&dst);
    V_VT(&src) = VT_I8; V_I8(&src) = -1LL;
    HRESULT hr = VariantChangeType(&dst, &src, 0, VT_UI8);
    CHECK(hr == S_OK && V_VT(&dst) == VT_UI8 && V_UI8(&dst) == 0xFFFFFFFFFFFFFFFFULL,
          "VT_I8(-1)->VT_UI8 hr=0x%08lx val=0x%llx", (unsigned long)hr, (unsigned long long)V_UI8(&dst));

    V_VT(&src) = VT_I8; V_I8(&src) = (-9223372036854775807LL - 1LL);
    hr = VariantChangeType(&dst, &src, 0, VT_UI8);
    CHECK(hr == S_OK && V_VT(&dst) == VT_UI8 && V_UI8(&dst) == 0x8000000000000000ULL,
          "VT_I8(INT64_MIN)->VT_UI8 hr=0x%08lx", (unsigned long)hr);

    V_VT(&src) = VT_UI8; V_UI8(&src) = 0xFFFFFFFFFFFFFFFFULL;
    hr = VariantChangeType(&dst, &src, 0, VT_I8);
    CHECK(hr == S_OK && V_VT(&dst) == VT_I8 && V_I8(&dst) == -1LL,
          "VT_UI8(MAX)->VT_I8 hr=0x%08lx val=%lld", (unsigned long)hr, (long long)V_I8(&dst));

    /* Cross-width negative VT_I4(-1) -> VT_UI8 must still overflow */
    V_VT(&src) = VT_I4; V_I4(&src) = -1;
    hr = VariantChangeType(&dst, &src, 0, VT_UI8);
    CHECK(hr == DISP_E_OVERFLOW, "VT_I4(-1)->VT_UI8 overflow hr=0x%08lx", (unsigned long)hr);

    /* S121-OPEN-9: SysReAllocStringLen(&b, NULL, n) preserves existing content across heap growth */
    BSTR b = SysAllocStringLen(L"hello", 5);
    CHECK(b != NULL && SysStringLen(b) == 5, "initial BSTR");
    CHECK(SysReAllocStringLen(&b, NULL, 3) && SysStringLen(b) == 3 && wcscmp(b, L"hel") == 0,
          "shrink with NULL keeps prefix");
    CHECK(SysReAllocStringLen(&b, NULL, 500) && SysStringLen(b) == 500 &&
          memcmp(b, L"hel", 6) == 0 && b[3] == 0 && b[500] == 0,
          "grow to 500 with NULL keeps prefix (got %04x %04x %04x)", b[0], b[1], b[2]);
    CHECK(SysReAllocStringLen(&b, NULL, 4096) && SysStringLen(b) == 4096 &&
          memcmp(b, L"hel", 6) == 0 && b[4096] == 0,
          "grow to 4096 with NULL keeps prefix");
    CHECK(SysReAllocStringLen(&b, NULL, 0) && SysStringLen(b) == 0 && b[0] == 0,
          "shrink to 0 with NULL");
    SysFreeString(b);

    BSTR b2 = NULL;
    CHECK(SysReAllocStringLen(&b2, NULL, 16) && b2 && SysStringLen(b2) == 16 && b2[0] == 0 && b2[16] == 0,
          "realloc from NULL with NULL src");
    SysFreeString(b2);

    /* S121-OPEN-30: VariantCopyInd NULL VT_BYREF -> E_FAIL, VariantChangeType -> DISP_E_TYPEMISMATCH, 2-level -> E_INVALIDARG */
    VARIANT bn, mid, outer;
    VariantInit(&bn); VariantInit(&mid); VariantInit(&outer); VariantInit(&dst);
    V_VT(&bn) = VT_BYREF | VT_I4; V_I4REF(&bn) = NULL;
    CHECK(VariantCopyInd(&dst, &bn) == E_FAIL, "VariantCopyInd(NULL VT_BYREF|VT_I4) -> E_FAIL");
    CHECK(VariantChangeType(&dst, &bn, 0, VT_I4) == DISP_E_TYPEMISMATCH, "VariantChangeType(NULL VT_BYREF|VT_I4) -> DISP_E_TYPEMISMATCH");
    V_VT(&bn) = VT_BYREF | VT_VARIANT; V_VARIANTREF(&bn) = NULL;
    CHECK(VariantCopyInd(&dst, &bn) == E_FAIL, "VariantCopyInd(NULL VT_BYREF|VT_VARIANT) -> E_FAIL");
    LONG fortytwo = 42;
    V_VT(&mid) = VT_BYREF | VT_I4; V_I4REF(&mid) = &fortytwo;
    V_VT(&outer) = VT_BYREF | VT_VARIANT; V_VARIANTREF(&outer) = &mid;
    CHECK(VariantCopyInd(&dst, &outer) == S_OK && V_VT(&dst) == VT_I4 && V_I4(&dst) == 42, "1-level VariantCopyInd");
    VARIANT outer2; VariantInit(&outer2);
    V_VT(&outer2) = VT_BYREF | VT_VARIANT; V_VARIANTREF(&outer2) = &outer;
    CHECK(VariantCopyInd(&dst, &outer2) == E_INVALIDARG, "2-level VariantCopyInd -> E_INVALIDARG");
}

/* SIB-DISP-BYREF-8: RichEdit TOM IDispatch::Invoke + ITextDocument::Open/Save VT_BYREF */
static void test_richedit_tom_byref(void)
{
    static const GUID kIID_ITextDocument = { 0x8CC497C0, 0xA1DF, 0x11CE, { 0x80, 0x98, 0x00, 0xAA, 0x00, 0x47, 0xBE, 0x5D } };
    LoadLibraryA("riched20.dll");
    HWND hw = CreateWindowExW(0, L"RichEdit20W", L"init", ES_MULTILINE, 0, 0, 120, 80, HWND_MESSAGE, NULL, NULL, NULL);
    CHECK(hw != NULL, "CreateWindowExW RichEdit20W");
    if (!hw) return;

    IUnknown *ole = NULL;
    IDispatch *doc = NULL;
    SendMessageW(hw, WM_USER + 60 /* EM_GETOLEINTERFACE */, 0, (LPARAM)&ole);
    CHECK(ole != NULL && IUnknown_QueryInterface(ole, &kIID_ITextDocument, (void **)&doc) == S_OK && doc,
          "QI ITextDocument");
    if (!doc) { if (ole) IUnknown_Release(ole); DestroyWindow(hw); return; }

    /* 1. TomDocAdapter::Invoke: Saved (VT_BYREF|VT_VARIANT->VT_I4), DefaultTabStop (VT_BYREF|VT_R4 & VT_BYREF|VT_VARIANT->VT_R4) */
    DISPID id = 0;
    CHECK(disp_get_id(doc, L"Saved", &id) == S_OK, "Doc.Saved id");
    VARIANT inner, vref, res;
    VariantInit(&inner); VariantInit(&vref);
    V_VT(&inner) = VT_I4; V_I4(&inner) = 0;
    V_VT(&vref) = VT_BYREF | VT_VARIANT; V_VARIANTREF(&vref) = &inner;
    CHECK(disp_put(doc, id, &vref) == S_OK, "Doc.Saved put VT_BYREF|VT_VARIANT");
    CHECK(disp_get(doc, id, &res) == S_OK && V_VT(&res) == VT_I4 && V_I4(&res) == 0, "Doc.Saved readback=0");

    CHECK(disp_get_id(doc, L"DefaultTabStop", &id) == S_OK, "Doc.DefaultTabStop id");
    float fval = 48.0f;
    V_VT(&vref) = VT_BYREF | VT_R4; V_R4REF(&vref) = &fval;
    CHECK(disp_put(doc, id, &vref) == S_OK, "Doc.DefaultTabStop put VT_BYREF|VT_R4");
    CHECK(disp_get(doc, id, &res) == S_OK && V_VT(&res) == VT_R4 && fabsf(V_R4(&res) - 48.0f) < 0.01f, "Doc.DefaultTabStop=48");

    /* 2. TomStoryRanges::Invoke: Item with VT_BYREF|VT_I4 & VT_BYREF|VT_VARIANT */
    CHECK(disp_get_id(doc, L"StoryRanges", &id) == S_OK && disp_get(doc, id, &res) == S_OK && V_VT(&res) == VT_DISPATCH && V_DISPATCH(&res),
          "Doc.StoryRanges");
    IDispatch *sr = V_DISPATCH(&res);
    LONG idx = 1;
    V_VT(&vref) = VT_BYREF | VT_I4; V_I4REF(&vref) = &idx;
    DISPPARAMS dp1 = { &vref, NULL, 1, 0 };
    VARIANT rngv; VariantInit(&rngv);
    CHECK(IDispatch_Invoke(sr, 0, &IID_NULL, 0x409, DISPATCH_METHOD, &dp1, &rngv, NULL, NULL) == S_OK &&
          V_VT(&rngv) == VT_DISPATCH && V_DISPATCH(&rngv), "StoryRanges.Item(VT_BYREF|VT_I4)");
    IDispatch *rng = V_DISPATCH(&rngv);

    /* 3. TomRange::Invoke: Text with VT_BYREF|VT_VARIANT->VT_BSTR, VT_BYREF|VT_BSTR, VT_BYREF|VT_VARIANT->VT_BYREF|VT_BSTR */
    BSTR s1 = SysAllocString(L"hello_byref");
    V_VT(&inner) = VT_BSTR; V_BSTR(&inner) = s1;
    V_VT(&vref) = VT_BYREF | VT_VARIANT; V_VARIANTREF(&vref) = &inner;
    CHECK(disp_put(rng, 0, &vref) == S_OK, "Range.Text put VT_BYREF|VT_VARIANT->VT_BSTR");
    CHECK(disp_get(rng, 0, &res) == S_OK && V_VT(&res) == VT_BSTR && wcsncmp(V_BSTR(&res), L"hello_byref", 11) == 0,
          "Range.Text readback 1");
    VariantClear(&res);

    BSTR s2 = SysAllocString(L"bstr_ref");
    V_VT(&vref) = VT_BYREF | VT_BSTR; V_BSTRREF(&vref) = &s2;
    CHECK(disp_put(rng, 0, &vref) == S_OK, "Range.Text put VT_BYREF|VT_BSTR");
    CHECK(disp_get(rng, 0, &res) == S_OK && V_VT(&res) == VT_BSTR && wcsncmp(V_BSTR(&res), L"bstr_ref", 8) == 0,
          "Range.Text readback 2");
    VariantClear(&res);

    /* Negative: 2-level VT_BYREF|VT_VARIANT, NULL pvarVal, unmapped pvarVal -> DISP_E_TYPEMISMATCH, no crash */
    VARIANT mid, bad;
    VariantInit(&mid); VariantInit(&bad);
    V_VT(&mid) = VT_BYREF | VT_VARIANT; V_VARIANTREF(&mid) = &inner;
    V_VT(&bad) = VT_BYREF | VT_VARIANT; V_VARIANTREF(&bad) = &mid;
    CHECK(disp_put(rng, 0, &bad) == DISP_E_TYPEMISMATCH, "Range.Text 2-level byref rejected");
    V_VARIANTREF(&bad) = NULL;
    CHECK(disp_put(rng, 0, &bad) == DISP_E_TYPEMISMATCH, "Range.Text NULL byref rejected");
    V_VARIANTREF(&bad) = (VARIANT *)(uintptr_t)0x1000;
    CHECK(disp_put(rng, 0, &bad) == DISP_E_TYPEMISMATCH, "Range.Text unmapped byref rejected");

    /* 4. TomFont::Invoke: Name (VT_BYREF|VT_VARIANT->VT_BSTR), Bold (VT_BYREF|VT_I4), Size (VT_BYREF|VT_VARIANT->VT_R4) */
    CHECK(disp_get_id(rng, L"Font", &id) == S_OK && disp_get(rng, id, &res) == S_OK && V_VT(&res) == VT_DISPATCH && V_DISPATCH(&res),
          "Range.Font");
    IDispatch *fnt = V_DISPATCH(&res);
    BSTR fnm = SysAllocString(L"Consolas");
    V_VT(&inner) = VT_BSTR; V_BSTR(&inner) = fnm;
    V_VT(&vref) = VT_BYREF | VT_VARIANT; V_VARIANTREF(&vref) = &inner;
    CHECK(disp_get_id(fnt, L"Name", &id) == S_OK && disp_put(fnt, id, &vref) == S_OK, "Font.Name put byref");
    LONG bval = -1;
    V_VT(&vref) = VT_BYREF | VT_I4; V_I4REF(&vref) = &bval;
    CHECK(disp_get_id(fnt, L"Bold", &id) == S_OK && disp_put(fnt, id, &vref) == S_OK, "Font.Bold put byref");
    CHECK(disp_get(fnt, id, &res) == S_OK && V_VT(&res) == VT_I4 && V_I4(&res) == -1, "Font.Bold readback=-1");
    V_VT(&inner) = VT_R4; V_R4(&inner) = 14.0f;
    V_VT(&vref) = VT_BYREF | VT_VARIANT; V_VARIANTREF(&vref) = &inner;
    CHECK(disp_get_id(fnt, L"Size", &id) == S_OK && disp_put(fnt, id, &vref) == S_OK, "Font.Size put byref");
    CHECK(disp_get(fnt, id, &res) == S_OK && V_VT(&res) == VT_R4 && fabsf(V_R4(&res) - 14.0f) < 0.1f, "Font.Size readback=14");

    /* 5. TomPara::Invoke: Alignment (VT_BYREF|VT_I4), SpaceBefore (VT_BYREF|VT_VARIANT->VT_R4) */
    CHECK(disp_get_id(rng, L"Para", &id) == S_OK && disp_get(rng, id, &res) == S_OK && V_VT(&res) == VT_DISPATCH && V_DISPATCH(&res),
          "Range.Para");
    IDispatch *para = V_DISPATCH(&res);
    LONG align = 1 /* tomAlignCenter */;
    V_VT(&vref) = VT_BYREF | VT_I4; V_I4REF(&vref) = &align;
    CHECK(disp_get_id(para, L"Alignment", &id) == S_OK && disp_put(para, id, &vref) == S_OK, "Para.Alignment put byref");
    CHECK(disp_get(para, id, &res) == S_OK && V_VT(&res) == VT_I4 && V_I4(&res) == 1, "Para.Alignment=1");
    V_VT(&inner) = VT_R4; V_R4(&inner) = 6.0f;
    V_VT(&vref) = VT_BYREF | VT_VARIANT; V_VARIANTREF(&vref) = &inner;
    CHECK(disp_get_id(para, L"SpaceBefore", &id) == S_OK && disp_put(para, id, &vref) == S_OK, "Para.SpaceBefore put byref");
    CHECK(disp_get(para, id, &res) == S_OK && V_VT(&res) == VT_R4 && fabsf(V_R4(&res) - 6.0f) < 0.1f, "Para.SpaceBefore=6");

    /* 6. ITextDocument::Open (slot 16) & Save (slot 17) with VT_BYREF|VT_VARIANT->VT_BSTR & ->VT_BYREF|VT_BSTR */
    typedef HRESULT (WINAPI *tom_open_save_t)(void *, VARIANT *, LONG, LONG);
    void **vtb = *(void ***)doc;
    tom_open_save_t fn_open = (tom_open_save_t)vtb[16];
    tom_open_save_t fn_save = (tom_open_save_t)vtb[17];

    WCHAR tmpdir[MAX_PATH] = { 0 }, fpath[MAX_PATH] = { 0 };
    GetTempPathW(MAX_PATH, tmpdir);
    wsprintfW(fpath, L"%stt_s120d_tom_%lu.txt", tmpdir, (unsigned long)GetCurrentProcessId());
    DeleteFileW(fpath);
    BSTR fb = SysAllocString(fpath);

    V_VT(&inner) = VT_BSTR; V_BSTR(&inner) = fb;
    V_VT(&vref) = VT_BYREF | VT_VARIANT; V_VARIANTREF(&vref) = &inner;
    CHECK(fn_save(doc, &vref, 0x20 /* tomCreateAlways */, 65001) == S_OK, "ITextDocument::Save VT_BYREF|VT_VARIANT->VT_BSTR");

    /* Clear text then Open with VT_BYREF|VT_VARIANT->VT_BYREF|VT_BSTR */
    BSTR empty_s = SysAllocString(L"cleared");
    V_VT(&inner) = VT_BSTR; V_BSTR(&inner) = empty_s;
    CHECK(disp_put(rng, 0, &inner) == S_OK, "clear text");

    VARIANT ref_bstr; VariantInit(&ref_bstr);
    V_VT(&ref_bstr) = VT_BYREF | VT_BSTR; V_BSTRREF(&ref_bstr) = &fb;
    V_VT(&vref) = VT_BYREF | VT_VARIANT; V_VARIANTREF(&vref) = &ref_bstr;
    CHECK(fn_open(doc, &vref, 0x30 /* tomOpenExisting */, 65001) == S_OK, "ITextDocument::Open VT_BYREF|VT_VARIANT->VT_BYREF|VT_BSTR");
    WCHAR wtxt[64] = { 0 };
    GetWindowTextW(hw, wtxt, 64);
    CHECK(wcsncmp(wtxt, L"bstr_ref", 8) == 0, "ITextDocument::Open restored saved text (got '%ls')", wtxt);

    /* Negative: 2-level VT_BYREF|VT_VARIANT & unmapped ptr on Open/Save -> E_INVALIDARG */
    V_VT(&mid) = VT_BYREF | VT_VARIANT; V_VARIANTREF(&mid) = &ref_bstr;
    V_VT(&bad) = VT_BYREF | VT_VARIANT; V_VARIANTREF(&bad) = &mid;
    CHECK(fn_open(doc, &bad, 0x30, 65001) == E_INVALIDARG, "Open rejects 2-level byref");
    CHECK(fn_save(doc, &bad, 0x20, 65001) == E_INVALIDARG, "Save rejects 2-level byref");
    V_VARIANTREF(&bad) = (VARIANT *)(uintptr_t)0x1000;
    CHECK(fn_open(doc, &bad, 0x30, 65001) == E_INVALIDARG, "Open rejects unmapped byref");
    CHECK(fn_save(doc, &bad, 0x20, 65001) == E_INVALIDARG, "Save rejects unmapped byref");

    DeleteFileW(fpath);
    SysFreeString(fb);
    SysFreeString(empty_s);
    SysFreeString(fnm);
    SysFreeString(s1);
    SysFreeString(s2);
    IDispatch_Release(para);
    IDispatch_Release(fnt);
    IDispatch_Release(rng);
    IDispatch_Release(sr);
    IDispatch_Release(doc);
    IUnknown_Release(ole);
    DestroyWindow(hw);
}

int main(int argc, char **argv)
{
    if (argc >= 3 && strcmp(argv[1], "--app-path-child") == 0) {
        WCHAR wpath[MAX_PATH] = { 0 };
        MultiByteToWideChar(CP_ACP, 0, argv[2], -1, wpath, MAX_PATH);
        char env[4096] = { 0 };
        GetEnvironmentVariableA("PATH", env, sizeof(env));
        HANDLE hf = CreateFileW(wpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) {
            DWORD w = 0;
            WriteFile(hf, env, (DWORD)strlen(env), &w, NULL);
            CloseHandle(hf);
        }
        return 0;
    }

    test_shell_app_paths_and_mta();
    test_oleaut_parity();
    test_richedit_tom_byref();

    printf("TEST_S120_D_OLE_RE_1440: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) printf("TEST_S120_D_OLE_RE_1440 OK\n");
    return g_fail ? 1 : 0;
}
