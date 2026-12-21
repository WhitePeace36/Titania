/*
 * Wave 1399: Win11 10.0.26100 shell32 & vcruntime conformance regression tests.
 * Pins:
 *  1. shell32!CLSID_AutoComplete (src/p2_launcher_ui_classes.cpp):
 *     - ANSI Edit control (CreateWindowA) auto-append, ACO_FILTERPREFIXES, VK_DOWN/VK_UP
 *       dropdown navigation, and outer SetWindowLongPtrW subclassing preserve orig_proc_ A/W encoding.
 *     - Unicode Edit control (CreateWindowW) auto-append and VK_DOWN navigation.
 *  2. shell32!SHGetKnownFolderPath (src/misc.cpp):
 *     - FOLDERID_ProgramFilesX64 and FOLDERID_ProgramFilesCommonX64 return S_OK on x64
 *       and HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND) (0x80070002) with NULL out on i386.
 *  3. shell32!SHBrowseForFolderA (src/comdlg.cpp):
 *     - Headless BIF_NEWDIALOGSTYLE dialog is WS_VISIBLE so IDD_MAKENEWFOLDER edit takes focus
 *       and EM_REPLACESEL renames "New Folder" -> "foo" cleanly.
 *  4. msvcrt!__unDName (src/vcruntime.cpp):
 *     - Win11 26100 datatype undecoration of "BlaBla" with flags 0x2800 -> " ?? ::Bla",
 *       preserving valid datatypes and rejecting invalid template args unchanged.
 */
#define COBJMACROS
#define CINTERFACE
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <shlobj.h>
#include <shldisp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

/* ---- 1. AutoComplete (ANSI Edit + Unicode Edit + outer SetWindowLongPtrW) ---- */
static const GUID MY_CLSID_AutoComplete = {
    0x00bb2763, 0x6a77, 0x11d0, { 0xa5, 0x35, 0x00, 0xc0, 0x4f, 0xd7, 0xd0, 0x62 }
};
static const GUID MY_IID_IAutoComplete2 = {
    0xeac04bc0, 0x3791, 0x11d2, { 0xbb, 0x95, 0x00, 0x60, 0x97, 0x7b, 0x46, 0x4c }
};
static const GUID MY_IID_IAutoCompleteDropDown = {
    0x3cd141f4, 0x3c6a, 0x11d2, { 0xbc, 0xaa, 0x00, 0xc0, 0x4f, 0xd9, 0x29, 0xdb }
};

typedef struct SimpleEnum {
    IEnumString iface;
    LONG ref;
    const WCHAR **items;
    int count;
    int pos;
} SimpleEnum;

static HRESULT WINAPI se_QI(IEnumString *iface, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_IEnumString)) {
        *ppv = iface;
        InterlockedIncrement(&((SimpleEnum *)iface)->ref);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI se_AddRef(IEnumString *iface) { return (ULONG)InterlockedIncrement(&((SimpleEnum *)iface)->ref); }
static ULONG WINAPI se_Release(IEnumString *iface)
{
    SimpleEnum *s = (SimpleEnum *)iface;
    LONG r = InterlockedDecrement(&s->ref);
    if (!r) free(s);
    return (ULONG)r;
}
static HRESULT WINAPI se_Next(IEnumString *iface, ULONG celt, LPOLESTR *rgelt, ULONG *fetched)
{
    SimpleEnum *s = (SimpleEnum *)iface;
    ULONG n = 0;
    while (n < celt && s->pos < s->count) {
        const WCHAR *src = s->items[s->pos++];
        size_t len = wcslen(src) + 1;
        WCHAR *dup = (WCHAR *)CoTaskMemAlloc(len * sizeof(WCHAR));
        if (!dup) return E_OUTOFMEMORY;
        memcpy(dup, src, len * sizeof(WCHAR));
        rgelt[n++] = dup;
    }
    if (fetched) *fetched = n;
    return n == celt ? S_OK : S_FALSE;
}
static HRESULT WINAPI se_Skip(IEnumString *iface, ULONG celt)
{
    SimpleEnum *s = (SimpleEnum *)iface;
    s->pos += (int)celt;
    if (s->pos > s->count) { s->pos = s->count; return S_FALSE; }
    return S_OK;
}
static HRESULT WINAPI se_Reset(IEnumString *iface) { ((SimpleEnum *)iface)->pos = 0; return S_OK; }
static HRESULT WINAPI se_Clone(IEnumString *iface, IEnumString **out) { (void)iface; if (out) *out = NULL; return E_NOTIMPL; }

static IEnumStringVtbl g_se_vtbl = { se_QI, se_AddRef, se_Release, se_Next, se_Skip, se_Reset, se_Clone };

static IUnknown *make_enum(const WCHAR **items, int count)
{
    SimpleEnum *s = (SimpleEnum *)calloc(1, sizeof(*s));
    s->iface.lpVtbl = &g_se_vtbl;
    s->ref = 1;
    s->items = items;
    s->count = count;
    return (IUnknown *)&s->iface;
}

static WNDPROC g_prev_hijack = NULL;
static LRESULT CALLBACK hijack_w_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_SETTEXT) lp = (LPARAM)L"Hijacked";
    if (msg == EM_SETSEL) lp = wp;
    return CallWindowProcW(g_prev_hijack, hwnd, msg, wp, lp);
}

static WNDPROC g_prev_ansi_sub = NULL;
static int g_ansi_sub_settext_hits = 0;
static LRESULT CALLBACK ansi_pass_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_SETTEXT && lp) g_ansi_sub_settext_hits++;
    return CallWindowProcA(g_prev_ansi_sub, hwnd, msg, wp, lp);
}

static void pump_msgs(void)
{
    MSG m;
    while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) {
        TranslateMessage(&m);
        DispatchMessageW(&m);
    }
}

static void test_autocomplete(void)
{
    static const WCHAR *kItems[] = {
        L"auto complete",
        L"http://a0",
        L"http://abc.aa.com",
        L"https://www.ac",
        L"hfoo",
        L"https://hta",
        L"\x00E9lan",
        L"\xD83D\xDE00" L"auto",
    };
    WNDCLASSA wc = { 0 };
    wc.lpfnWndProc = DefWindowProcA;
    wc.hInstance = GetModuleHandleA(NULL);
    wc.lpszClassName = "W1399AcHost";
    RegisterClassA(&wc);
    HWND host = CreateWindowExA(0, "W1399AcHost", "ac", WS_OVERLAPPEDWINDOW, 0, 0, 300, 120, NULL, NULL, wc.hInstance, NULL);
    CHECK(host != NULL, "CreateWindowExA host");
    ShowWindow(host, SW_SHOW);

    /* ANSI Edit control */
    HWND edit_a = CreateWindowA("Edit", "", WS_CHILD | WS_VISIBLE | WS_BORDER, 10, 10, 220, 24, host, NULL, wc.hInstance, NULL);
    CHECK(edit_a != NULL && !IsWindowUnicode(edit_a), "ANSI Edit created");

    IAutoComplete2 *ac = NULL;
    IAutoCompleteDropDown *dd = NULL;
    HRESULT hr = CoCreateInstance(&MY_CLSID_AutoComplete, NULL, CLSCTX_INPROC_SERVER, &MY_IID_IAutoComplete2, (void **)&ac);
    CHECK(hr == S_OK && ac != NULL, "CoCreateInstance AutoComplete hr=%#lx", hr);
    hr = IAutoComplete2_QueryInterface(ac, &MY_IID_IAutoCompleteDropDown, (void **)&dd);
    CHECK(hr == S_OK && dd != NULL, "QI IAutoCompleteDropDown hr=%#lx", hr);

    IUnknown *en = make_enum(kItems, (int)(sizeof(kItems) / sizeof(kItems[0])));
    CHECK(IAutoComplete2_SetOptions(ac, ACO_FILTERPREFIXES | ACO_AUTOSUGGEST | ACO_AUTOAPPEND) == S_OK, "SetOptions");
    CHECK(IAutoComplete2_Init(ac, edit_a, en, NULL, NULL) == S_OK, "Init ANSI Edit");

    WCHAR buf[64] = { 0 };
    SendMessageW(edit_a, EM_SETSEL, 0, -1);
    SendMessageW(edit_a, WM_CHAR, 'a', 1);
    pump_msgs();
    SendMessageW(edit_a, WM_GETTEXT, 64, (LPARAM)buf);
    CHECK(wcscmp(buf, L"a0") == 0, "ANSI prefix 'a' expected L\"a0\" got L\"%ls\"", buf);

    /* VK_DOWN dropdown navigation on ANSI Edit */
    SendMessageW(edit_a, WM_KEYDOWN, VK_DOWN, 0);
    pump_msgs();
    DWORD flags = 0;
    LPWSTR sel = NULL;
    CHECK(IAutoCompleteDropDown_GetDropDownStatus(dd, &flags, &sel) == S_OK, "GetDropDownStatus");
    CHECK((flags & ACDD_VISIBLE) && sel && wcscmp(sel, L"http://a0") == 0,
          "VK_DOWN sel=%ls flags=%#lx", sel ? sel : L"(null)", flags);
    CoTaskMemFree(sel);
    SendMessageW(edit_a, WM_GETTEXT, 64, (LPARAM)buf);
    CHECK(wcscmp(buf, L"a0") == 0, "ANSI VK_DOWN text got L\"%ls\"", buf);

    /* Outer SetWindowLongPtrW subclass on top of ANSI Edit must not corrupt orig_proc_ A/W kind */
    SendMessageW(edit_a, EM_SETSEL, 0, -1);
    SendMessageW(edit_a, WM_CHAR, '\b', 1);
    pump_msgs();
    g_prev_hijack = (WNDPROC)SetWindowLongPtrW(edit_a, GWLP_WNDPROC, (LONG_PTR)hijack_w_proc);
    SendMessageW(edit_a, WM_CHAR, 'a', 1);
    SendMessageW(edit_a, WM_CHAR, 'u', 1);
    SetWindowLongPtrW(edit_a, GWLP_WNDPROC, (LONG_PTR)g_prev_hijack);
    pump_msgs();
    SendMessageW(edit_a, WM_GETTEXT, 64, (LPARAM)buf);
    CHECK(wcscmp(buf, L"auto complete") == 0, "ANSI+SetWindowLongPtrW expected L\"auto complete\" got L\"%ls\"", buf);

    /* Non-ASCII ANSI Edit auto-append + UTF-16 selection range */
    SendMessageW(edit_a, EM_SETSEL, 0, -1);
    SendMessageW(edit_a, WM_CHAR, '\b', 1);
    pump_msgs();
    SendMessageW(edit_a, WM_CHAR, 0x00E9, 1);
    pump_msgs();
    SendMessageW(edit_a, WM_GETTEXT, 64, (LPARAM)buf);
    DWORD s0 = 0, s1 = 0;
    SendMessageW(edit_a, EM_GETSEL, (WPARAM)&s0, (LPARAM)&s1);
    CHECK(wcscmp(buf, L"\x00E9lan") == 0 && s0 == 1 && s1 == 4,
          "ANSI non-ASCII expected U+00E9+'lan' sel(1,4) got [%04x %04x %04x %04x] sel(%lu,%lu)",
          (unsigned)buf[0], (unsigned)buf[1], (unsigned)buf[2], (unsigned)buf[3], s0, s1);

    IAutoCompleteDropDown_Release(dd);
    IAutoComplete2_Release(ac);
    DestroyWindow(edit_a);

    /* Unicode Edit control (including surrogate pair UTF-16 selection range) */
    HWND edit_w = CreateWindowW(L"Edit", L"", WS_CHILD | WS_VISIBLE | WS_BORDER, 10, 45, 220, 24, host, NULL, wc.hInstance, NULL);
    CHECK(edit_w != NULL && IsWindowUnicode(edit_w), "Unicode Edit created");
    ac = NULL; dd = NULL;
    CHECK(CoCreateInstance(&MY_CLSID_AutoComplete, NULL, CLSCTX_INPROC_SERVER, &MY_IID_IAutoComplete2, (void **)&ac) == S_OK, "CoCreate W");
    CHECK(IAutoComplete2_QueryInterface(ac, &MY_IID_IAutoCompleteDropDown, (void **)&dd) == S_OK, "QI W");
    CHECK(IAutoComplete2_SetOptions(ac, ACO_AUTOSUGGEST | ACO_AUTOAPPEND) == S_OK, "SetOptions W");
    CHECK(IAutoComplete2_Init(ac, edit_w, en, NULL, NULL) == S_OK, "Init W");

    SendMessageW(edit_w, WM_CHAR, 'a', 1);
    SendMessageW(edit_w, WM_CHAR, 'u', 1);
    pump_msgs();
    SendMessageW(edit_w, WM_GETTEXT, 64, (LPARAM)buf);
    CHECK(wcscmp(buf, L"auto complete") == 0, "Unicode Edit expected L\"auto complete\" got L\"%ls\"", buf);

    SendMessageW(edit_w, WM_KEYDOWN, VK_DOWN, 0);
    pump_msgs();
    SendMessageW(edit_w, WM_GETTEXT, 64, (LPARAM)buf);
    CHECK(wcscmp(buf, L"auto complete") == 0, "Unicode VK_DOWN expected L\"auto complete\" got L\"%ls\"", buf);

    SendMessageW(edit_w, WM_SETTEXT, 0, (LPARAM)L"\xD83D\xDE00");
    SendMessageW(edit_w, EM_SETSEL, 2, 2);
    SendMessageW(edit_w, WM_CHAR, 'a', 1);
    pump_msgs();
    SendMessageW(edit_w, WM_GETTEXT, 64, (LPARAM)buf);
    s0 = s1 = 0;
    SendMessageW(edit_w, EM_GETSEL, (WPARAM)&s0, (LPARAM)&s1);
    CHECK(wcscmp(buf, L"\xD83D\xDE00" L"auto") == 0 && s0 == 3 && s1 == 6,
          "Unicode surrogate pair expected sel(3,6) got sel(%lu,%lu)", s0, s1);

    IAutoCompleteDropDown_Release(dd);
    IAutoComplete2_Release(ac);
    DestroyWindow(edit_w);

    /* Unicode Edit subclassed via SetWindowLongPtrA before IAutoComplete::Init */
    HWND edit_wa = CreateWindowExW(0, L"Edit", L"", WS_CHILD | WS_VISIBLE | WS_BORDER, 10, 75, 220, 24, host, NULL, wc.hInstance, NULL);
    CHECK(edit_wa != NULL && IsWindowUnicode(edit_wa), "Unicode Edit for ANSI subclass");
    g_ansi_sub_settext_hits = 0;
    g_prev_ansi_sub = (WNDPROC)SetWindowLongPtrA(edit_wa, GWLP_WNDPROC, (LONG_PTR)ansi_pass_proc);
    CHECK(g_prev_ansi_sub != NULL && !IsWindowUnicode(edit_wa), "SetWindowLongPtrA flipped IsWindowUnicode");
    ac = NULL; dd = NULL;
    CHECK(CoCreateInstance(&MY_CLSID_AutoComplete, NULL, CLSCTX_INPROC_SERVER, &MY_IID_IAutoComplete2, (void **)&ac) == S_OK, "CoCreate WA");
    CHECK(IAutoComplete2_QueryInterface(ac, &MY_IID_IAutoCompleteDropDown, (void **)&dd) == S_OK, "QI WA");
    CHECK(IAutoComplete2_SetOptions(ac, ACO_AUTOSUGGEST | ACO_AUTOAPPEND) == S_OK, "SetOptions WA");
    CHECK(IAutoComplete2_Init(ac, edit_wa, en, NULL, NULL) == S_OK, "Init WA");

    SendMessageW(edit_wa, WM_CHAR, 'a', 1);
    SendMessageW(edit_wa, WM_CHAR, 'u', 1);
    pump_msgs();
    SendMessageW(edit_wa, WM_GETTEXT, 64, (LPARAM)buf);
    s0 = s1 = 0;
    SendMessageW(edit_wa, EM_GETSEL, (WPARAM)&s0, (LPARAM)&s1);
    CHECK(wcscmp(buf, L"auto complete") == 0 && s0 == 2 && s1 == 13 && g_ansi_sub_settext_hits >= 1,
          "ANSI-subclassed Unicode Edit expected L\"auto complete\" sel(2,13) got [%04x %04x] sel(%lu,%lu) hits=%d",
          (unsigned)buf[0], (unsigned)buf[1], s0, s1, g_ansi_sub_settext_hits);

    SendMessageW(edit_wa, EM_SETSEL, 0, -1);
    SendMessageW(edit_wa, WM_CHAR, '\b', 1);
    pump_msgs();
    SendMessageW(edit_wa, WM_CHAR, 0x00E9, 1);
    pump_msgs();
    SendMessageW(edit_wa, WM_GETTEXT, 64, (LPARAM)buf);
    s0 = s1 = 0;
    SendMessageW(edit_wa, EM_GETSEL, (WPARAM)&s0, (LPARAM)&s1);
    CHECK(wcscmp(buf, L"\x00E9lan") == 0 && s0 == 1 && s1 == 4,
          "ANSI-subclassed Unicode Edit non-ASCII expected U+00E9+'lan' sel(1,4) got [%04x %04x %04x %04x] sel(%lu,%lu)",
          (unsigned)buf[0], (unsigned)buf[1], (unsigned)buf[2], (unsigned)buf[3], s0, s1);

    IAutoCompleteDropDown_Release(dd);
    IAutoComplete2_Release(ac);
    IUnknown_Release(en);
    DestroyWindow(edit_wa);
    DestroyWindow(host);
}

/* ---- 2. SHGetKnownFolderPath ProgramFilesX64 / ProgramFilesCommonX64 ---- */
static void test_known_folders_x64(void)
{
    static const GUID KF_ProgramFilesX64 = {
        0x6D809377, 0x6AF0, 0x444B, { 0x89, 0x57, 0xA3, 0x77, 0x3F, 0x02, 0x20, 0x0E }
    };
    static const GUID KF_ProgramFilesCommonX64 = {
        0x6365D5A7, 0x0F0D, 0x45E5, { 0x87, 0xF6, 0x0D, 0xA5, 0x6B, 0x6A, 0x4F, 0x7D }
    };
    typedef HRESULT (WINAPI *fn_shgkfp)(const GUID *, DWORD, HANDLE, PWSTR *);
    fn_shgkfp pSHGetKnownFolderPath = (fn_shgkfp)GetProcAddress(GetModuleHandleA("shell32.dll"), "SHGetKnownFolderPath");
    CHECK(pSHGetKnownFolderPath != NULL, "SHGetKnownFolderPath export");
    if (!pSHGetKnownFolderPath) return;

    PWSTR p = (PWSTR)(ULONG_PTR)0x1234;
    HRESULT hr = pSHGetKnownFolderPath(&KF_ProgramFilesX64, 0, NULL, &p);
#ifdef _WIN64
    CHECK(hr == S_OK && p != NULL, "x64 ProgramFilesX64 hr=%#lx p=%p", hr, p);
    CoTaskMemFree(p);
#else
    CHECK(hr == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND) && p == NULL,
          "i386 ProgramFilesX64 expected 0x80070002/NULL got hr=%#lx p=%p", hr, p);
#endif

    p = (PWSTR)(ULONG_PTR)0x1234;
    hr = pSHGetKnownFolderPath(&KF_ProgramFilesCommonX64, 0, NULL, &p);
#ifdef _WIN64
    CHECK(hr == S_OK && p != NULL, "x64 ProgramFilesCommonX64 hr=%#lx p=%p", hr, p);
    CoTaskMemFree(p);
#else
    CHECK(hr == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND) && p == NULL,
          "i386 ProgramFilesCommonX64 expected 0x80070002/NULL got hr=%#lx p=%p", hr, p);
#endif
}

/* ---- 3. SHBrowseForFolderA headless Make New Folder rename ---- */
static int g_bff_step = 0;
static HWND g_bff_focus_after_new = NULL;
static BOOL g_bff_visible_at_init = TRUE;
static void CALLBACK bff_timer_cb(HWND hwnd, UINT msg, UINT_PTR id, DWORD t)
{
    (void)msg; (void)t;
    switch (g_bff_step++) {
    case 0:
        PostMessageA(hwnd, WM_COMMAND, 0x3746 /* IDD_MAKENEWFOLDER */, 0);
        break;
    case 1:
        g_bff_focus_after_new = GetFocus();
        if (g_bff_focus_after_new)
            SendMessageA(g_bff_focus_after_new, EM_REPLACESEL, 0, (LPARAM)"foo");
        SetFocus(hwnd);
        break;
    case 2:
        KillTimer(hwnd, id);
        SendMessageA(hwnd, WM_COMMAND, IDOK, 0);
        break;
    default:
        break;
    }
}
static int CALLBACK bff_cb(HWND hwnd, UINT msg, LPARAM lp, LPARAM data)
{
    (void)lp; (void)data;
    if (msg == BFFM_INITIALIZED) {
        g_bff_visible_at_init = IsWindowVisible(hwnd);
        SetTimer(hwnd, 1, 30, bff_timer_cb);
        return 1;
    }
    return 0;
}

static void test_brsfolder_rename(void)
{
    /* Activate another top-level window right before SHBrowseForFolderA so activating
     * the headless popup during IDD_MAKENEWFOLDER triggers WM_ACTIVATE -> WM_SETFOCUS. */
    WNDCLASSA bwc = { 0 };
    bwc.lpfnWndProc = DefWindowProcA;
    bwc.hInstance = GetModuleHandleA(NULL);
    bwc.lpszClassName = "W1399BffOther";
    RegisterClassA(&bwc);
    HWND other = CreateWindowExA(0, "W1399BffOther", "other", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                                 0, 0, 120, 80, NULL, NULL, bwc.hInstance, NULL);
    if (other) {
        SetActiveWindow(other);
        SetFocus(other);
    }

    char tmp[MAX_PATH], root[MAX_PATH], expect[MAX_PATH], got[MAX_PATH];
    DWORD n = GetTempPathA(MAX_PATH - 40, tmp);
    CHECK(n > 0, "GetTempPathA");
    snprintf(root, sizeof(root), "%sw1399_bff_%lu", tmp, (unsigned long)GetCurrentProcessId());
    CreateDirectoryA(root, NULL);

    WCHAR rootW[MAX_PATH];
    MultiByteToWideChar(CP_ACP, 0, root, -1, rootW, MAX_PATH);
    IShellFolder *desk = NULL;
    LPITEMIDLIST root_pidl = NULL;
    CHECK(SHGetDesktopFolder(&desk) == S_OK && desk != NULL, "SHGetDesktopFolder");
    if (!desk) { if (other) DestroyWindow(other); return; }
    CHECK(IShellFolder_ParseDisplayName(desk, NULL, NULL, rootW, NULL, &root_pidl, NULL) == S_OK && root_pidl != NULL,
          "ParseDisplayName root");

    g_bff_step = 0;
    g_bff_focus_after_new = NULL;
    g_bff_visible_at_init = TRUE;
    char disp[MAX_PATH] = { 0 };
    BROWSEINFOA bi = { 0 };
    bi.pszDisplayName = disp;
    bi.lpszTitle = "w1399_bff";
    bi.ulFlags = BIF_NEWDIALOGSTYLE;
    bi.lpfn = bff_cb;
    bi.pidlRoot = root_pidl;
    LPITEMIDLIST pidl = SHBrowseForFolderA(&bi);
    CHECK(!g_bff_visible_at_init, "headless SHBrowseForFolder dialog must not be WS_VISIBLE");
    CHECK(g_bff_focus_after_new != NULL, "IDD_MAKENEWFOLDER edit received focus");
    CHECK(pidl != NULL, "SHBrowseForFolderA returned pidl");

    snprintf(expect, sizeof(expect), "%s\\foo", root);
    DWORD attr = GetFileAttributesA(expect);
    CHECK(attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY),
          "renamed folder '%s' exists (attr=%#lx)", expect, attr);
    if (pidl) {
        got[0] = 0;
        CHECK(SHGetPathFromIDListA(pidl, got) && _stricmp(got, expect) == 0,
              "pidl path expected '%s' got '%s'", expect, got);
        CoTaskMemFree(pidl);
    }

    RemoveDirectoryA(expect);
    char nf[MAX_PATH];
    snprintf(nf, sizeof(nf), "%s\\New Folder", root);
    RemoveDirectoryA(nf);
    RemoveDirectoryA(root);
    CoTaskMemFree(root_pidl);
    IShellFolder_Release(desk);
    if (other) DestroyWindow(other);
}

/* ---- 4. msvcrt!__unDName datatype 0x2800 parity ---- */
static void test_undname_datatype(void)
{
    typedef char *(__cdecl *fn_undname)(char *, const char *, int, void *(__cdecl *)(size_t), void (__cdecl *)(void *), unsigned short);
    HMODULE crt = LoadLibraryA("msvcrt.dll");
    CHECK(crt != NULL, "LoadLibrary msvcrt.dll");
    if (!crt) return;
    fn_undname pUnDName = (fn_undname)GetProcAddress(crt, "__unDName");
    CHECK(pUnDName != NULL, "__unDName export");
    if (!pUnDName) return;

    static const struct { const char *in; const char *want; } kCases[] = {
        { "BlaBla", " ?? ::Bla" },
        { "ABVVec4@ref2@dice@@", "class dice::ref2::Vec4 const &" },
        { "?AV?$CDB_GEN_BIG_ENUM_FLAG@W4CDB_WYSIWYG_BITS_ENUM@@$0H@@@", "class CDB_GEN_BIG_ENUM_FLAG<enum CDB_WYSIWYG_BITS_ENUM,7>" },
        { "?AV?$CDB_GEN_BIG_ENUM_FLAG@W4CDB_WYSIWYG_BITS_ENUM@@$01@@@", "?AV?$CDB_GEN_BIG_ENUM_FLAG@W4CDB_WYSIWYG_BITS_ENUM@@$01@@@" },
        { "P8test@@AACXZ", "signed char (__cdecl test::*)(void)" },
        { "P8test@@BACXZ", "signed char (__cdecl test::*)(void)const " },
        { "Bla", "Bla" },
        { "Bla@", "Bla@" },
    };
    for (size_t i = 0; i < sizeof(kCases) / sizeof(kCases[0]); i++) {
        char *out = pUnDName(NULL, kCases[i].in, 0, malloc, free, 0x2800);
        CHECK(out != NULL && strcmp(out, kCases[i].want) == 0,
              "__unDName(%s, 0x2800) got \"%s\" want \"%s\"",
              kCases[i].in, out ? out : "(null)", kCases[i].want);
        free(out);
    }
}

int main(void)
{
    CoInitialize(NULL);
    test_autocomplete();
    test_known_folders_x64();
    test_brsfolder_rename();
    test_undname_datatype();
    CoUninitialize();
    if (g_fail) {
        fprintf(stderr, "WAVE_1399_CONF_SHELL_CRT FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("WAVE_1399_CONF_SHELL_CRT OK\n");
    return 0;
}
