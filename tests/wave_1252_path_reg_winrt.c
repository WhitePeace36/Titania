/* Wave 1252: Win11 26100 parity regression test for kernel32:path, WinRT Windows.Foundation.Uri,
 * and Registry paths (src/ntdll.cpp & src/registry.cpp).
 */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt " (gle=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, GetLastError()); \
        g_fail++; \
    } \
} while (0)

#ifndef NTSTATUS
typedef LONG NTSTATUS;
#endif
#ifndef STATUS_SUCCESS
#define STATUS_SUCCESS ((NTSTATUS)0x00000000L)
#endif
#ifndef STATUS_ACCESS_DENIED
#define STATUS_ACCESS_DENIED ((NTSTATUS)0xC0000022L)
#endif
#ifndef STATUS_OBJECT_NAME_INVALID
#define STATUS_OBJECT_NAME_INVALID ((NTSTATUS)0xC0000033L)
#endif
#ifndef STATUS_OBJECT_PATH_SYNTAX_BAD
#define STATUS_OBJECT_PATH_SYNTAX_BAD ((NTSTATUS)0xC000003BL)
#endif

#ifndef BASE_SEARCH_PATH_ENABLE_SAFE_SEARCHMODE
#define BASE_SEARCH_PATH_ENABLE_SAFE_SEARCHMODE  0x00000001u
#define BASE_SEARCH_PATH_DISABLE_SAFE_SEARCHMODE 0x00010000u
#define BASE_SEARCH_PATH_PERMANENT               0x00008000u
#endif

#ifndef REG_OPTION_BACKUP_RESTORE
#define REG_OPTION_BACKUP_RESTORE 0x00000004u
#endif
#ifndef REG_OPTION_OPEN_LINK
#define REG_OPTION_OPEN_LINK      0x00000008u
#endif

typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } UNICODE_STRING_;
typedef struct {
    ULONG Length; HANDLE RootDirectory; UNICODE_STRING_ *ObjectName;
    ULONG Attributes; PVOID SecurityDescriptor; PVOID SecurityQualityOfService;
} OBJECT_ATTRIBUTES_;

static void init_oa(OBJECT_ATTRIBUTES_ *oa, UNICODE_STRING_ *us, HANDLE root, const WCHAR *s, ULONG attrs)
{
    size_t n = wcslen(s);
    us->Buffer = (PWSTR)s;
    us->Length = (USHORT)(n * sizeof(WCHAR));
    us->MaximumLength = (USHORT)((n + 1) * sizeof(WCHAR));
    memset(oa, 0, sizeof(*oa));
    oa->Length = sizeof(*oa);
    oa->RootDirectory = root;
    oa->ObjectName = us;
    oa->Attributes = attrs;
}

/* =========================================================================
 * 1. kernel32:path — CheckNameLegalDOS8Dot3, LdrGetDllPath, SearchPath ActCtx, SetSearchPathMode
 * ========================================================================= */
static void test_dos83(void)
{
    HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
    typedef BOOL (WINAPI *fnW)(LPCWSTR, LPSTR, DWORD, PBOOL, PBOOL);
    typedef BOOL (WINAPI *fnA)(LPCSTR, LPSTR, DWORD, PBOOL, PBOOL);
    fnW pW = (fnW)GetProcAddress(k32, "CheckNameLegalDOS8Dot3W");
    fnA pA = (fnA)GetProcAddress(k32, "CheckNameLegalDOS8Dot3A");
    CHECK(pW && pA, "CheckNameLegalDOS8Dot3 missing");
    if (!pW || !pA) return;

    BOOL legal = FALSE, space = TRUE;
    CHECK(pW(L"", NULL, 0, &space, &legal) && legal == TRUE && space == FALSE, "DOS83W empty");
    legal = FALSE; space = TRUE;
    CHECK(pA("", NULL, 0, &space, &legal) && legal == TRUE && space == FALSE, "DOS83A empty");

    legal = FALSE; space = FALSE;
    CHECK(pW(L"test est.txt", NULL, 0, &space, &legal) && legal == TRUE && space == TRUE, "DOS83W space");
    legal = FALSE; space = FALSE;
    CHECK(pA("test est.txt", NULL, 0, &space, &legal) && legal == TRUE && space == TRUE, "DOS83A space");

    legal = TRUE; space = FALSE;
    CHECK(pW(L"too_long_base.txt", NULL, 0, &space, &legal) && legal == FALSE, "DOS83W long");
    legal = TRUE;
    CHECK(pW(L"a.b.c", NULL, 0, &space, &legal) && legal == FALSE, "DOS83W twodots");
}

static void test_ldr_get_dll_path(void)
{
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
    typedef NTSTATUS (WINAPI *get_t)(const WCHAR *, ULONG, WCHAR **, WCHAR **);
    typedef void (WINAPI *rel_t)(WCHAR *);
    typedef BOOL (WINAPI *sdd_t)(LPCWSTR);
    get_t pLdrGetDllPath = (get_t)GetProcAddress(nt, "LdrGetDllPath");
    rel_t pRtlReleasePath = (rel_t)GetProcAddress(nt, "RtlReleasePath");
    sdd_t pSetDllDirectoryW = (sdd_t)GetProcAddress(k32, "SetDllDirectoryW");
    CHECK(pLdrGetDllPath && pRtlReleasePath && pSetDllDirectoryW, "LdrGetDllPath/SetDllDirectoryW missing");
    if (!pLdrGetDllPath || !pRtlReleasePath || !pSetDllDirectoryW) return;

    WCHAR sys[MAX_PATH] = {}, win[MAX_PATH] = {}, mod[MAX_PATH] = {};
    GetSystemDirectoryW(sys, MAX_PATH);
    GetWindowsDirectoryW(win, MAX_PATH);
    GetModuleFileNameW(NULL, mod, MAX_PATH);
    WCHAR *sl = wcsrchr(mod, L'\\');
    if (sl) *sl = 0;

    /* SetDllDirectoryW: dlldir must appear right after app_dir and before System32, and no '.' after Windows */
    CHECK(pSetDllDirectoryW(L"C:\\"), "SetDllDirectoryW(C:\\)");
    WCHAR *path = NULL, *unk = (WCHAR *)(uintptr_t)0xdeadbeef;
    NTSTATUS st = pLdrGetDllPath(NULL, 0, &path, &unk);
    CHECK(st == STATUS_SUCCESS && path != NULL && unk == NULL, "LdrGetDllPath(dlldir) st=0x%lx", (long)st);
    if (path) {
        WCHAR expect[1024];
        swprintf(expect, 1024, L"%ls;C:\\;%ls;", mod, sys);
        CHECK(_wcsnicmp(path, expect, wcslen(expect)) == 0, "LdrGetDllPath dlldir order: got=%ls", path);
        CHECK(wcsstr(path, L";.;") == NULL, "LdrGetDllPath with dlldir must not include '.': %ls", path);
        pRtlReleasePath(path);
    }
    pSetDllDirectoryW(NULL);

    /* LOAD_WITH_ALTERED_SEARCH_PATH: forward slash "temp/foo" must fall back to app_dir, backslash "temp\\foo" uses "temp" */
    path = NULL;
    st = pLdrGetDllPath(L"temp/foo", LOAD_WITH_ALTERED_SEARCH_PATH, &path, &unk);
    CHECK(st == STATUS_SUCCESS && path != NULL, "LdrGetDllPath(temp/foo) st=0x%lx", (long)st);
    if (path) {
        WCHAR pfx[MAX_PATH + 4];
        swprintf(pfx, MAX_PATH + 4, L"%ls;", mod);
        CHECK(_wcsnicmp(path, pfx, wcslen(pfx)) == 0, "LdrGetDllPath(temp/foo) should start with app_dir, got=%ls", path);
        pRtlReleasePath(path);
    }
    path = NULL;
    st = pLdrGetDllPath(L"temp\\foo", LOAD_WITH_ALTERED_SEARCH_PATH, &path, &unk);
    CHECK(st == STATUS_SUCCESS && path != NULL, "LdrGetDllPath(temp\\foo) st=0x%lx", (long)st);
    if (path) {
        CHECK(_wcsnicmp(path, L"temp;", 5) == 0, "LdrGetDllPath(temp\\foo) should start with temp;, got=%ls", path);
        pRtlReleasePath(path);
    }
}

static void write_file_str(const WCHAR *path, const char *data)
{
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(h, data, (DWORD)strlen(data), &wr, NULL);
        CloseHandle(h);
    }
}

static void test_search_path_actctx(void)
{
#ifdef _WIN64
    const char *arch = "amd64";
#else
    const char *arch = "x86";
#endif
    WCHAR tmp[MAX_PATH] = {}, dep_p[MAX_PATH] = {}, main_p[MAX_PATH] = {};
    GetTempPathW(MAX_PATH, tmp);
    swprintf(dep_p, MAX_PATH, L"%lsw1252dep1.manifest", tmp);
    swprintf(main_p, MAX_PATH, L"%lsw1252main.manifest", tmp);

    char dep_xml[512], main_xml[512];
    snprintf(dep_xml, sizeof(dep_xml),
        "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">"
        "<assemblyIdentity version=\"1.2.3.4\" name=\"w1252dep1\" type=\"win32\" processorArchitecture=\"%s\"/>"
        "<file name=\"w1252dep.dll\"/>"
        "<file name=\"w1252bare\"/>"
        "<file name=\"kernel32.dll\"/>"
        "</assembly>", arch);
    snprintf(main_xml, sizeof(main_xml),
        "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">"
        "<assemblyIdentity version=\"1.2.3.4\" name=\"W1252.Main\" type=\"win32\"/>"
        "<dependency><dependentAssembly>"
        "<assemblyIdentity type=\"win32\" name=\"w1252dep1\" version=\"1.2.3.4\" processorArchitecture=\"%s\"/>"
        "</dependentAssembly></dependency></assembly>", arch);

    write_file_str(dep_p, dep_xml);
    write_file_str(main_p, main_xml);

    ACTCTXW ac;
    memset(&ac, 0, sizeof(ac));
    ac.cbSize = sizeof(ac);
    ac.lpSource = main_p;
    HANDLE hctx = CreateActCtxW(&ac);
    DeleteFileW(dep_p);
    DeleteFileW(main_p);
    CHECK(hctx != INVALID_HANDLE_VALUE, "CreateActCtxW failed");
    if (hctx == INVALID_HANDLE_VALUE) return;

    WCHAR bufW[MAX_PATH] = {}, k32_norm[MAX_PATH] = {}, winDir[MAX_PATH] = {};
    char bufA[MAX_PATH] = {};
    GetWindowsDirectoryW(winDir, MAX_PATH);
    CHECK(SearchPathW(NULL, L"w1252dep.dll", NULL, MAX_PATH, bufW, NULL) == 0, "before activate should fail");
    CHECK(SearchPathW(NULL, L"kernel32.dll", NULL, MAX_PATH, k32_norm, NULL) > 0, "normal kernel32 SearchPathW");

    ULONG_PTR cookie = 0;
    CHECK(ActivateActCtx(hctx, &cookie), "ActivateActCtx failed");

    DWORD r = SearchPathW(NULL, L"w1252dep.dll", NULL, MAX_PATH, bufW, NULL);
    CHECK(r > 0 && r == wcslen(bufW) && wcsstr(bufW, L"w1252dep.dll") != NULL, "ActCtx SearchPathW w1252dep.dll got=%ls", bufW);

    r = SearchPathA(NULL, "w1252dep.dll", ".ext", MAX_PATH, bufA, NULL);
    CHECK(r > 0 && r == strlen(bufA) && strstr(bufA, "w1252dep.dll") != NULL, "ActCtx SearchPathA w1252dep.dll+.ext got=%s", bufA);

    r = SearchPathW(NULL, L"w1252dep", L".dll", MAX_PATH, bufW, NULL);
    CHECK(r > 0 && r == wcslen(bufW), "ActCtx SearchPathW w1252dep+.dll");

    r = SearchPathW(NULL, L"w1252dep", L".ext", MAX_PATH, bufW, NULL);
    CHECK(r == 0, "ActCtx SearchPathW w1252dep+.ext should fail, got=%lu", (unsigned long)r);

    r = SearchPathW(NULL, L"w1252bare", NULL, MAX_PATH, bufW, NULL);
    CHECK(r > 0 && r == wcslen(bufW) && wcsstr(bufW, L"w1252bare") != NULL, "ActCtx SearchPathW w1252bare got=%ls", bufW);

    r = SearchPathW(NULL, L"w1252dep", NULL, MAX_PATH, bufW, NULL);
    CHECK(r > 0 && r == wcslen(bufW), "ActCtx SearchPathW w1252dep no-ext fallback");

    r = SearchPathW(NULL, L"./w1252dep.dll", NULL, MAX_PATH, bufW, NULL);
    CHECK(r == 0, "ActCtx SearchPathW ./w1252dep.dll should fail");

    r = SearchPathW(winDir, L"w1252dep.dll", NULL, MAX_PATH, bufW, NULL);
    CHECK(r == 0, "ActCtx SearchPathW explicit lpPath should fail");

    r = SearchPathW(NULL, L"kernel32.dll", NULL, MAX_PATH, bufW, NULL);
    CHECK(r > 0 && _wcsicmp(bufW, k32_norm) != 0, "ActCtx SearchPathW kernel32.dll should redirect: got=%ls norm=%ls", bufW, k32_norm);

    CHECK(DeactivateActCtx(0, cookie), "DeactivateActCtx failed");
    ReleaseActCtx(hctx);
}

static void test_search_path_mode(void)
{
    HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    typedef BOOL (WINAPI *sspm_t)(DWORD);
    typedef NTSTATUS (WINAPI *gsp_t)(WCHAR **);
    typedef void (WINAPI *rel_t)(WCHAR *);
    sspm_t pSSPM = (sspm_t)GetProcAddress(k32, "SetSearchPathMode");
    gsp_t pRtlGetSearchPath = (gsp_t)GetProcAddress(nt, "RtlGetSearchPath");
    rel_t pRtlReleasePath = (rel_t)GetProcAddress(nt, "RtlReleasePath");
    CHECK(pSSPM && pRtlGetSearchPath && pRtlReleasePath, "SetSearchPathMode/RtlGetSearchPath missing");
    if (!pSSPM || !pRtlGetSearchPath || !pRtlReleasePath) return;

    /* Invalid flag combinations rejected with ERROR_INVALID_PARAMETER */
    SetLastError(0xdead);
    CHECK(!pSSPM(0) && GetLastError() == ERROR_INVALID_PARAMETER, "SSPM(0)");
    SetLastError(0xdead);
    CHECK(!pSSPM(BASE_SEARCH_PATH_PERMANENT) && GetLastError() == ERROR_INVALID_PARAMETER, "SSPM(PERMANENT)");
    SetLastError(0xdead);
    CHECK(!pSSPM(BASE_SEARCH_PATH_DISABLE_SAFE_SEARCHMODE | BASE_SEARCH_PATH_PERMANENT) &&
          GetLastError() == ERROR_INVALID_PARAMETER, "SSPM(DISABLE|PERMANENT)");

    WCHAR orig[MAX_PATH] = {}, tmp[MAX_PATH] = {}, dir[MAX_PATH] = {}, sys[MAX_PATH] = {}, buf[MAX_PATH] = {};
    GetCurrentDirectoryW(MAX_PATH, orig);
    GetTempPathW(MAX_PATH, tmp);
    GetSystemDirectoryW(sys, MAX_PATH);
    swprintf(dir, MAX_PATH, L"%lsw1252_spm_%lu", tmp, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(dir, NULL);
    CHECK(SetCurrentDirectoryW(dir), "SetCurrentDirectoryW temp");
    write_file_str(L"kernel32.dll", "dummy");

    WCHAR expect_cwd[MAX_PATH], expect_sys[MAX_PATH];
    swprintf(expect_cwd, MAX_PATH, L"%ls\\kernel32.dll", dir);
    swprintf(expect_sys, MAX_PATH, L"%ls\\kernel32.dll", sys);

    /* Default: cwd searched before System32 */
    CHECK(SearchPathW(NULL, L"kernel32.dll", NULL, MAX_PATH, buf, NULL) > 0 && _wcsicmp(buf, expect_cwd) == 0,
          "default SearchPathW got=%ls expect=%ls", buf, expect_cwd);

    /* Enable safe mode: System32 searched before cwd, and RtlGetSearchPath places '.' after Windows */
    CHECK(pSSPM(BASE_SEARCH_PATH_ENABLE_SAFE_SEARCHMODE), "SSPM(ENABLE)");
    CHECK(SearchPathW(NULL, L"kernel32.dll", NULL, MAX_PATH, buf, NULL) > 0 && _wcsicmp(buf, expect_sys) == 0,
          "safe SearchPathW got=%ls expect=%ls", buf, expect_sys);
    WCHAR *sp = NULL;
    CHECK(pRtlGetSearchPath(&sp) == STATUS_SUCCESS && sp != NULL, "RtlGetSearchPath safe");
    if (sp) {
        const WCHAR *dot = wcsstr(sp, L";.;");
        const WCHAR *sysp = wcsstr(sp, sys);
        CHECK(dot && sysp && dot > sysp, "RtlGetSearchPath safe '.' after System32: %ls", sp);
        pRtlReleasePath(sp);
    }

    /* Disable safe mode: cwd before System32 again */
    CHECK(pSSPM(BASE_SEARCH_PATH_DISABLE_SAFE_SEARCHMODE), "SSPM(DISABLE)");
    CHECK(SearchPathW(NULL, L"kernel32.dll", NULL, MAX_PATH, buf, NULL) > 0 && _wcsicmp(buf, expect_cwd) == 0,
          "disabled SearchPathW got=%ls expect=%ls", buf, expect_cwd);
    sp = NULL;
    CHECK(pRtlGetSearchPath(&sp) == STATUS_SUCCESS && sp != NULL, "RtlGetSearchPath unsafe");
    if (sp) {
        const WCHAR *dot = wcsstr(sp, L";.;");
        const WCHAR *sysp = wcsstr(sp, sys);
        CHECK(dot && sysp && dot < sysp, "RtlGetSearchPath unsafe '.' before System32: %ls", sp);
        pRtlReleasePath(sp);
    }

    /* Enable permanent: cannot disable or re-apply ENABLE without PERMANENT, can re-apply ENABLE|PERMANENT */
    CHECK(pSSPM(BASE_SEARCH_PATH_ENABLE_SAFE_SEARCHMODE | BASE_SEARCH_PATH_PERMANENT), "SSPM(ENABLE|PERMANENT)");
    SetLastError(0xdead);
    CHECK(!pSSPM(BASE_SEARCH_PATH_DISABLE_SAFE_SEARCHMODE) && GetLastError() == ERROR_ACCESS_DENIED, "SSPM(DISABLE) after perm");
    SetLastError(0xdead);
    CHECK(!pSSPM(BASE_SEARCH_PATH_ENABLE_SAFE_SEARCHMODE) && GetLastError() == ERROR_ACCESS_DENIED, "SSPM(ENABLE) after perm");
    CHECK(pSSPM(BASE_SEARCH_PATH_ENABLE_SAFE_SEARCHMODE | BASE_SEARCH_PATH_PERMANENT), "SSPM(ENABLE|PERMANENT) repeat");
    CHECK(SearchPathW(NULL, L"kernel32.dll", NULL, MAX_PATH, buf, NULL) > 0 && _wcsicmp(buf, expect_sys) == 0,
          "perm safe SearchPathW got=%ls", buf);

    DeleteFileW(L"kernel32.dll");
    SetCurrentDirectoryW(orig);
    RemoveDirectoryW(dir);
}

/* =========================================================================
 * 2. WinRT Windows.Foundation.Uri (all 7 fixes)
 * ========================================================================= */
typedef HRESULT (WINAPI *PFN_RoInit)(int);
typedef void    (WINAPI *PFN_RoUninit)(void);
typedef HRESULT (WINAPI *PFN_RoGetAF)(void *, const GUID *, void **);
typedef HRESULT (WINAPI *PFN_WCS)(const WCHAR *, UINT32, void **);
typedef HRESULT (WINAPI *PFN_WDS)(void *);
typedef const WCHAR *(WINAPI *PFN_WGSRB)(void *, UINT32 *);

static PFN_WCS pWcs;
static PFN_WDS pWds;
static PFN_WGSRB pWgsrb;

static void *mk_hs(const WCHAR *s)
{
    void *h = NULL;
    pWcs(s, (UINT32)wcslen(s), &h);
    return h;
}
static BOOL hs_eq(void *h, const WCHAR *expect)
{
    if (!expect) return h == NULL;
    if (!h) return FALSE;
    const WCHAR *p = pWgsrb(h, NULL);
    return p && wcscmp(p, expect) == 0;
}

#define VTBL(obj) (*(void ***)(obj))
#define VC(obj, idx, fn_t) ((fn_t)(VTBL(obj)[(idx)]))

typedef HRESULT (WINAPI *PFN_QI)(void *, const GUID *, void **);
typedef ULONG   (WINAPI *PFN_Rel)(void *);
typedef HRESULT (WINAPI *PFN_GetHs)(void *, void **);
typedef HRESULT (WINAPI *PFN_CreateUri)(void *, void *, void **);
typedef HRESULT (WINAPI *PFN_CreateRel)(void *, void *, void *, void **);
typedef HRESULT (WINAPI *PFN_Equals)(void *, void *, BYTE *);
typedef HRESULT (WINAPI *PFN_Combine)(void *, void *, void **);

static void check_uri_prop(void *u, int idx, const WCHAR *expect, const char *label)
{
    void *hs = (void *)(uintptr_t)0xdead;
    HRESULT hr = VC(u, idx, PFN_GetHs)(u, &hs);
    const WCHAR *got = hs ? pWgsrb(hs, NULL) : NULL;
    CHECK(hr == S_OK && hs_eq(hs, expect), "%s: hr=0x%lx got=%ls expect=%ls",
          label, (long)hr, got ? got : L"(null)", expect ? expect : L"(null)");
    if (hs) pWds(hs);
}

static void test_winrt_uri(void)
{
    HMODULE cb = LoadLibraryW(L"combase.dll");
    CHECK(cb != NULL, "LoadLibrary combase.dll");
    if (!cb) return;
    PFN_RoInit pRoInit = (PFN_RoInit)GetProcAddress(cb, "RoInitialize");
    PFN_RoUninit pRoUninit = (PFN_RoUninit)GetProcAddress(cb, "RoUninitialize");
    PFN_RoGetAF pRoGetAF = (PFN_RoGetAF)GetProcAddress(cb, "RoGetActivationFactory");
    pWcs = (PFN_WCS)GetProcAddress(cb, "WindowsCreateString");
    pWds = (PFN_WDS)GetProcAddress(cb, "WindowsDeleteString");
    pWgsrb = (PFN_WGSRB)GetProcAddress(cb, "WindowsGetStringRawBuffer");
    CHECK(pRoInit && pRoUninit && pRoGetAF && pWcs && pWds && pWgsrb, "combase exports");
    if (!pRoInit || !pRoGetAF || !pWcs || !pWds || !pWgsrb) return;

    pRoInit(1 /* RO_INIT_MULTITHREADED */);
    static const GUID IID_UriF  = { 0x44a9796f, 0x723e, 0x4fdf, { 0xa2,0x18,0x03,0x3e,0x75,0xb0,0xc0,0x84 } };
    static const GUID IID_Canon = { 0x758d9661, 0x221c, 0x480f, { 0xa3,0x39,0x50,0x65,0x66,0x73,0xf4,0x6f } };

    void *cls = mk_hs(L"Windows.Foundation.Uri");
    void *uf = NULL;
    CHECK(pRoGetAF(cls, &IID_UriF, &uf) == S_OK && uf, "RoGetActivationFactory Uri");
    pWds(cls);
    if (!uf) { pRoUninit(); return; }

    /* IUriRuntimeClass vtable indices:
     * 6:AbsoluteUri, 7:DisplayUri, 8:Domain, 9:Extension, 10:Fragment, 11:Host,
     * 12:Password, 13:Path, 14:Query, 16:RawUri, 17:SchemeName, 18:UserName, 21:Equals, 22:CombineUri */

    /* 1. CreateUri(NULL, &out) -> E_POINTER */
    void *u = (void *)1;
    CHECK(VC(uf, 6, PFN_CreateUri)(uf, NULL, &u) == E_POINTER && u == NULL, "CreateUri(NULL) -> E_POINTER");
    u = (void *)1;
    CHECK(VC(uf, 7, PFN_CreateRel)(uf, NULL, NULL, &u) == E_POINTER && u == NULL, "CreateWithRelativeUri(NULL) -> E_POINTER");

    /* 2. Backslash normalization (after splitting ?query / #frag, only http/https/ftp/file) */
    {
        void *s = mk_hs(L"http://a\\b//c\\d?e\\f#g\\h");
        CHECK(VC(uf, 6, PFN_CreateUri)(uf, s, &u) == S_OK && u, "CreateUri http backslash");
        pWds(s);
        if (u) {
            check_uri_prop(u, 6,  L"http://a/b//c/d?e\\f#g\\h", "bs http abs");
            check_uri_prop(u, 11, L"a", "bs http host");
            check_uri_prop(u, 13, L"/b//c/d", "bs http path");
            check_uri_prop(u, 14, L"?e\\f", "bs http query");
            check_uri_prop(u, 10, L"#g\\h", "bs http frag");
            VC(u, 2, PFN_Rel)(u);
        }
        s = mk_hs(L"dummy://a\\b//c\\d?e\\f#g\\h");
        CHECK(VC(uf, 6, PFN_CreateUri)(uf, s, &u) == S_OK && u, "CreateUri dummy backslash");
        pWds(s);
        if (u) {
            check_uri_prop(u, 11, L"a\\b", "bs dummy host");
            check_uri_prop(u, 13, L"//c\\d", "bs dummy path");
            VC(u, 2, PFN_Rel)(u);
        }
    }

    /* 3. %20 encoding */
    {
        void *s = mk_hs(L"http://us er:pass word@exam ple.com/pa th?qu ery=val ue#frag ment");
        CHECK(VC(uf, 6, PFN_CreateUri)(uf, s, &u) == S_OK && u, "CreateUri spaces");
        pWds(s);
        if (u) {
            check_uri_prop(u, 6,  L"http://us%20er:pass%20word@exam%20ple.com/pa%20th?qu ery=val ue#frag ment", "sp abs");
            check_uri_prop(u, 7,  L"http://exam%20ple.com/pa%20th?qu ery=val ue#frag ment", "sp disp");
            check_uri_prop(u, 8,  L"exam%20ple.com", "sp domain");
            check_uri_prop(u, 11, L"exam%20ple.com", "sp host");
            check_uri_prop(u, 12, L"pass%20word", "sp pass");
            check_uri_prop(u, 13, L"/pa%20th", "sp path");
            check_uri_prop(u, 18, L"us%20er", "sp user");
            VC(u, 2, PFN_Rel)(u);
        }
        s = mk_hs(L"file://a b/c d");
        CHECK(VC(uf, 6, PFN_CreateUri)(uf, s, &u) == S_OK && u, "CreateUri file spaces");
        pWds(s);
        if (u) {
            check_uri_prop(u, 6,  L"file://a%20b/c%20d", "sp file abs");
            check_uri_prop(u, 11, L"a%20b", "sp file host");
            check_uri_prop(u, 13, L"/c%20d", "sp file path");
            VC(u, 2, PFN_Rel)(u);
        }
        s = mk_hs(L"dummy://us er:pass word@exam ple.com/pa th");
        CHECK(VC(uf, 6, PFN_CreateUri)(uf, s, &u) == S_OK && u, "CreateUri dummy spaces");
        pWds(s);
        if (u) {
            check_uri_prop(u, 11, L"exam ple.com", "sp dummy host untouched");
            check_uri_prop(u, 13, L"/pa th", "sp dummy path untouched");
            VC(u, 2, PFN_Rel)(u);
        }
    }

    /* 4 & 5. IPv4 canonicalization & Domain computation */
    {
        struct { const WCHAR *in; const WCHAR *host; const WCHAR *dom; } cases[] = {
            { L"http://1/",                L"0.0.0.1",     NULL },
            { L"http://1.2/",              L"1.0.0.2",     NULL },
            { L"http://1.2.3/",            L"1.2.0.3",     NULL },
            { L"http://1.2.3.4/",          L"1.2.3.4",     NULL },
            { L"http://4294967296/",       L"4294967296",  NULL },
            { L"dummy://1.2/",             L"1.2",         NULL },
            { L"telnet://192.0.2.16:80/",  L"192.0.2.16",  NULL },
            { L"http://[::1]/",            L"::1",         NULL },
            { L"http://www.sub.example.com/", L"www.sub.example.com", L"example.com" },
            { L"dummy://example.com:/",    L"example.com:", L"example.com:" },
        };
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
            void *s = mk_hs(cases[i].in);
            u = NULL;
            CHECK(VC(uf, 6, PFN_CreateUri)(uf, s, &u) == S_OK && u, "CreateUri ipv4/dom %zu", i);
            pWds(s);
            if (u) {
                check_uri_prop(u, 11, cases[i].host, "ipv4/dom host");
                check_uri_prop(u, 8,  cases[i].dom,  "ipv4/dom domain");
                VC(u, 2, PFN_Rel)(u);
            }
        }
    }

    /* 6. Drive-letter file:, file://C:/, UNC \\server\share, dot-segment clamping */
    {
        void *s = mk_hs(L"C:\\my dir\\a\\..\\b.txt");
        u = NULL;
        CHECK(VC(uf, 6, PFN_CreateUri)(uf, s, &u) == S_OK && u, "CreateUri implicit drive");
        pWds(s);
        if (u) {
            check_uri_prop(u, 6,  L"file:///C:/my%20dir/b.txt", "implicit drive abs");
            check_uri_prop(u, 13, L"/C:/my%20dir/b.txt", "implicit drive path");
            void *rel = mk_hs(L"/top.txt"), *u2 = NULL;
            CHECK(VC(u, 22, PFN_Combine)(u, rel, &u2) == S_OK && u2, "implicit drive CombineUri");
            pWds(rel);
            if (u2) {
                check_uri_prop(u2, 6, L"file:///C:/top.txt", "implicit drive CombineUri /top.txt");
                VC(u2, 2, PFN_Rel)(u2);
            }
            VC(u, 2, PFN_Rel)(u);
        }

        s = mk_hs(L"\\\\server\\share\\a\\..\\b c.txt");
        u = NULL;
        CHECK(VC(uf, 6, PFN_CreateUri)(uf, s, &u) == S_OK && u, "CreateUri UNC");
        pWds(s);
        if (u) {
            check_uri_prop(u, 6,  L"file://server/share/b%20c.txt", "UNC abs");
            check_uri_prop(u, 11, L"server", "UNC host");
            check_uri_prop(u, 13, L"/share/b%20c.txt", "UNC path");
            VC(u, 2, PFN_Rel)(u);
        }

        s = mk_hs(L"file://C:/foo");
        u = NULL;
        CHECK(VC(uf, 6, PFN_CreateUri)(uf, s, &u) == S_OK && u, "CreateUri file://C:/foo");
        pWds(s);
        if (u) {
            check_uri_prop(u, 11, NULL, "file://C:/foo host empty");
            check_uri_prop(u, 13, L"/C:/foo", "file://C:/foo path");
            check_uri_prop(u, 6,  L"file:///C:/foo", "file://C:/foo abs");
            VC(u, 2, PFN_Rel)(u);
        }

        s = mk_hs(L"file:///C:/a/../../b");
        u = NULL;
        CHECK(VC(uf, 6, PFN_CreateUri)(uf, s, &u) == S_OK && u, "CreateUri file clamp");
        pWds(s);
        if (u) {
            check_uri_prop(u, 13, L"/C:/b", "file clamp path keeps C:");
            check_uri_prop(u, 6,  L"file:///C:/b", "file clamp abs");
            VC(u, 2, PFN_Rel)(u);
        }
    }

    /* 7. AbsoluteCanonicalUri, Equals, CombineUri */
    {
        void *s = mk_hs(L"http://example.com/\x00e4\x00f6\x00fc?x=%2f");
        u = NULL;
        CHECK(VC(uf, 6, PFN_CreateUri)(uf, s, &u) == S_OK && u, "CreateUri canon");
        pWds(s);
        if (u) {
            void *canon = NULL;
            CHECK(VC(u, 0, PFN_QI)(u, &IID_Canon, &canon) == S_OK && canon, "QI IUriRuntimeClassWithAbsoluteCanonical");
            if (canon) {
                check_uri_prop(canon, 6, L"http://example.com/%C3%A4%C3%B6%C3%BC?x=%2F", "AbsoluteCanonicalUri");
                VC(canon, 2, PFN_Rel)(canon);
            }
            VC(u, 2, PFN_Rel)(u);
        }

        void *s1 = mk_hs(L"http://example.com/a#frag1"), *s2 = mk_hs(L"http://example.com/a#frag2");
        void *u1 = NULL, *u2 = NULL;
        CHECK(VC(uf, 6, PFN_CreateUri)(uf, s1, &u1) == S_OK && VC(uf, 6, PFN_CreateUri)(uf, s2, &u2) == S_OK, "Equals frag create");
        pWds(s1); pWds(s2);
        if (u1 && u2) {
            BYTE eq = 0;
            CHECK(VC(u1, 21, PFN_Equals)(u1, u2, &eq) == S_OK && eq == 1, "Equals ignores fragment");
            VC(u1, 2, PFN_Rel)(u1); VC(u2, 2, PFN_Rel)(u2);
        }

        s1 = mk_hs(L"http:"); s2 = mk_hs(L"https:");
        u1 = NULL; u2 = NULL;
        CHECK(VC(uf, 6, PFN_CreateUri)(uf, s1, &u1) == S_OK && VC(uf, 6, PFN_CreateUri)(uf, s2, &u2) == S_OK, "Equals empty-body create");
        pWds(s1); pWds(s2);
        if (u1 && u2) {
            BYTE eq = 1;
            CHECK(VC(u1, 21, PFN_Equals)(u1, u2, &eq) == S_OK && eq == 0, "Equals http: != https:");
            VC(u1, 2, PFN_Rel)(u1); VC(u2, 2, PFN_Rel)(u2);
        }

        s1 = mk_hs(L"http://example.com/a/b");
        u1 = NULL;
        CHECK(VC(uf, 6, PFN_CreateUri)(uf, s1, &u1) == S_OK && u1, "CombineUri base");
        pWds(s1);
        if (u1) {
            void *r1 = mk_hs(L"foo?next=http://x"), *out = NULL;
            CHECK(VC(u1, 22, PFN_Combine)(u1, r1, &out) == S_OK && out, "CombineUri query with ://");
            pWds(r1);
            if (out) { check_uri_prop(out, 6, L"http://example.com/a/foo?next=http://x", "CombineUri query ://"); VC(out, 2, PFN_Rel)(out); }

            void *r2 = mk_hs(L"mailto:a@b"); out = NULL;
            CHECK(VC(u1, 22, PFN_Combine)(u1, r2, &out) == S_OK && out, "CombineUri mailto:");
            pWds(r2);
            if (out) { check_uri_prop(out, 6, L"mailto:a@b", "CombineUri mailto"); VC(out, 2, PFN_Rel)(out); }

            void *r3 = mk_hs(L"c\\d?e\\f"); out = NULL;
            CHECK(VC(u1, 22, PFN_Combine)(u1, r3, &out) == S_OK && out, "CombineUri backslash");
            pWds(r3);
            if (out) { check_uri_prop(out, 6, L"http://example.com/a/c/d?e\\f", "CombineUri backslash"); VC(out, 2, PFN_Rel)(out); }

            VC(u1, 2, PFN_Rel)(u1);
        }
    }

    VC(uf, 2, PFN_Rel)(uf);
    pRoUninit();
}

/* =========================================================================
 * 3. Registry Paths (all 5 fixes)
 * ========================================================================= */
static BOOL get_user_sid_w(WCHAR *out, size_t cap)
{
    HANDLE tok = NULL;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) return FALSE;
    BYTE buf[512];
    DWORD need = 0;
    BOOL ok = GetTokenInformation(tok, TokenUser, buf, sizeof(buf), &need);
    CloseHandle(tok);
    if (!ok) return FALSE;
    HMODULE adv = GetModuleHandleW(L"advapi32.dll");
    typedef BOOL (WINAPI *cs_t)(PSID, LPWSTR *);
    cs_t pConv = (cs_t)GetProcAddress(adv, "ConvertSidToStringSidW");
    if (!pConv) return FALSE;
    LPWSTR s = NULL;
    if (!pConv(((TOKEN_USER *)buf)->User.Sid, &s) || !s) return FALSE;
    wcsncpy(out, s, cap - 1);
    out[cap - 1] = 0;
    LocalFree(s);
    return TRUE;
}

static void test_registry_paths(void)
{
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    HMODULE adv = GetModuleHandleW(L"advapi32.dll");
    typedef NTSTATUS (WINAPI *nt_open_t)(PHANDLE, ACCESS_MASK, OBJECT_ATTRIBUTES_ *);
    typedef NTSTATUS (WINAPI *nt_open_ex_t)(PHANDLE, ACCESS_MASK, OBJECT_ATTRIBUTES_ *, ULONG);
    typedef NTSTATUS (WINAPI *nt_set_val_t)(HANDLE, UNICODE_STRING_ *, ULONG, ULONG, PVOID, ULONG);
    typedef NTSTATUS (WINAPI *nt_close_t)(HANDLE);
    typedef NTSTATUS (WINAPI *rtl_adj_t)(ULONG, BOOLEAN, BOOLEAN, PBOOLEAN);
    typedef LSTATUS (WINAPI *rename_t)(HKEY, LPCWSTR, LPCWSTR);
    typedef LSTATUS (WINAPI *copy_t)(HKEY, LPCWSTR, HKEY);
    typedef LSTATUS (WINAPI *deltree_t)(HKEY, LPCWSTR);

    nt_open_t pNtOpenKey = (nt_open_t)GetProcAddress(nt, "NtOpenKey");
    nt_open_ex_t pNtOpenKeyEx = (nt_open_ex_t)GetProcAddress(nt, "NtOpenKeyEx");
    nt_set_val_t pNtSetValueKey = (nt_set_val_t)GetProcAddress(nt, "NtSetValueKey");
    nt_close_t pNtClose = (nt_close_t)GetProcAddress(nt, "NtClose");
    rtl_adj_t pRtlAdjustPrivilege = (rtl_adj_t)GetProcAddress(nt, "RtlAdjustPrivilege");
    rename_t pRegRenameKey = (rename_t)GetProcAddress(adv, "RegRenameKey");
    copy_t pRegCopyTreeW = (copy_t)GetProcAddress(adv, "RegCopyTreeW");
    deltree_t pRegDeleteTreeW = (deltree_t)GetProcAddress(adv, "RegDeleteTreeW");
    CHECK(pNtOpenKey && pNtOpenKeyEx && pNtSetValueKey && pNtClose && pRtlAdjustPrivilege, "ntdll reg exports");
    if (!pNtOpenKey || !pNtOpenKeyEx || !pNtSetValueKey || !pNtClose || !pRtlAdjustPrivilege) return;

    WCHAR sid[128] = {};
    CHECK(get_user_sid_w(sid, 128), "get_user_sid_w");

    /* 1. \Registry\User\<SID>_Classes & HKEY_USERS\<SID>_Classes */
    {
        HKEY hk = NULL;
        DWORD val = 0x1252u, got = 0, sz = sizeof(got), typ = 0;
        CHECK(RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\Classes\\TitaniaW1252Cls", 0, NULL,
                              REG_OPTION_VOLATILE, KEY_ALL_ACCESS, NULL, &hk, NULL) == ERROR_SUCCESS, "create HKCU Classes key");
        if (hk) {
            RegSetValueExW(hk, L"Tag", 0, REG_DWORD, (const BYTE *)&val, sizeof(val));
            RegCloseKey(hk);
        }

        WCHAR hku_sub[256];
        swprintf(hku_sub, 256, L"%ls_cLaSsEs\\TitaniaW1252Cls", sid);
        hk = NULL;
        CHECK(RegOpenKeyExW(HKEY_USERS, hku_sub, 0, KEY_QUERY_VALUE, &hk) == ERROR_SUCCESS && hk, "HKU\\<SID>_Classes open");
        if (hk) {
            CHECK(RegQueryValueExW(hk, L"Tag", NULL, &typ, (BYTE *)&got, &sz) == ERROR_SUCCESS && got == 0x1252u, "HKU\\<SID>_Classes read");
            RegCloseKey(hk);
        }

        WCHAR nt_cls[320];
        swprintf(nt_cls, 320, L"\\Registry\\User\\%ls_Classes\\TitaniaW1252Cls", sid);
        OBJECT_ATTRIBUTES_ oa; UNICODE_STRING_ us;
        init_oa(&oa, &us, NULL, nt_cls, 0x40);
        HANDLE nh = NULL;
        NTSTATUS st = pNtOpenKey(&nh, KEY_QUERY_VALUE, &oa);
        CHECK(st == STATUS_SUCCESS && nh, "NtOpenKey \\Registry\\User\\<SID>_Classes st=0x%lx", (long)st);
        if (nh) {
            got = 0; sz = sizeof(got);
            CHECK(RegQueryValueExW((HKEY)nh, L"Tag", NULL, &typ, (BYTE *)&got, &sz) == ERROR_SUCCESS && got == 0x1252u, "NT <SID>_Classes read");
            pNtClose(nh);
        }
        RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\Classes\\TitaniaW1252Cls");
    }

    /* 2. Consecutive '\\' under \Registry\ */
    {
        OBJECT_ATTRIBUTES_ oa; UNICODE_STRING_ us; HANDLE nh = NULL;
        init_oa(&oa, &us, NULL, L"\\Registry\\\\Machine\\\\Software", 0x40);
        CHECK(pNtOpenKey(&nh, KEY_READ, &oa) == STATUS_SUCCESS && nh, "NtOpenKey \\Registry\\\\Machine\\\\Software");
        if (nh) pNtClose(nh);

        nh = NULL;
        init_oa(&oa, &us, NULL, L"\\Registry\\Machine\\\\Software", 0x40);
        CHECK(pNtOpenKey(&nh, KEY_READ, &oa) == STATUS_SUCCESS && nh, "NtOpenKey \\Registry\\Machine\\\\Software");
        if (nh) pNtClose(nh);

        WCHAR u2[256];
        swprintf(u2, 256, L"\\Registry\\\\User\\\\%ls\\\\Software", sid);
        nh = NULL;
        init_oa(&oa, &us, NULL, u2, 0x40);
        CHECK(pNtOpenKey(&nh, KEY_READ, &oa) == STATUS_SUCCESS && nh, "NtOpenKey \\Registry\\\\User\\\\<SID>\\\\Software");
        if (nh) pNtClose(nh);

        /* \\Registry\Machine stays rejected as STATUS_OBJECT_NAME_INVALID */
        nh = NULL;
        init_oa(&oa, &us, NULL, L"\\\\Registry\\Machine", 0x40);
        CHECK(pNtOpenKey(&nh, KEY_READ, &oa) == STATUS_OBJECT_NAME_INVALID, "NtOpenKey \\\\Registry\\Machine");

        /* RootDirectory != NULL + \sub stays STATUS_OBJECT_PATH_SYNTAX_BAD */
        HKEY hsw = NULL;
        if (RegOpenKeyExW(HKEY_CURRENT_USER, L"Software", 0, KEY_READ, &hsw) == ERROR_SUCCESS) {
            nh = NULL;
            init_oa(&oa, &us, hsw, L"\\Classes", 0x40);
            CHECK(pNtOpenKey(&nh, KEY_READ, &oa) == STATUS_OBJECT_PATH_SYNTAX_BAD, "NtOpenKey RootDir + \\sub");
            RegCloseKey(hsw);
        }
    }

    /* 3. Leading '\' rejection in delete_key / rename_key / copy_tree */
    {
        HKEY hbase = NULL, hsub = NULL, hdst = NULL;
        CHECK(RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaW1252Lead", 0, NULL,
                              REG_OPTION_VOLATILE, KEY_ALL_ACCESS, NULL, &hbase, NULL) == ERROR_SUCCESS, "create lead base");
        if (hbase) {
            if (RegCreateKeyExW(hbase, L"Sub", 0, NULL, REG_OPTION_VOLATILE, KEY_ALL_ACCESS, NULL, &hsub, NULL) == ERROR_SUCCESS)
                RegCloseKey(hsub);
            RegCreateKeyExW(hbase, L"Dst", 0, NULL, REG_OPTION_VOLATILE, KEY_ALL_ACCESS, NULL, &hdst, NULL);

            CHECK(RegDeleteKeyW(hbase, L"\\Sub") == ERROR_BAD_PATHNAME, "RegDeleteKeyW leading \\");
            if (pRegDeleteTreeW) CHECK(pRegDeleteTreeW(hbase, L"\\Sub") == ERROR_BAD_PATHNAME, "RegDeleteTreeW leading \\");
            if (pRegRenameKey) CHECK(pRegRenameKey(hbase, L"\\Sub", L"Sub2") == ERROR_BAD_PATHNAME, "RegRenameKey leading \\");
            if (pRegCopyTreeW && hdst) CHECK(pRegCopyTreeW(hbase, L"\\Sub", hdst) == ERROR_BAD_PATHNAME, "RegCopyTreeW leading \\");

            if (hdst) RegCloseKey(hdst);
            RegDeleteKeyW(hbase, L"Dst");
            RegDeleteKeyW(hbase, L"Sub");
            RegCloseKey(hbase);
            RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\TitaniaW1252Lead");
        }
    }

    /* 4. RegCreateKeyExW/A(hKey, NULL, ...) -> ERROR_INVALID_PARAMETER (out checked first -> ERROR_BADKEY) */
    {
        HKEY hout = (HKEY)(uintptr_t)0xdead;
        CHECK(RegCreateKeyExW(HKEY_CURRENT_USER, NULL, 0, NULL, 0, KEY_READ, NULL, &hout, NULL) == ERROR_INVALID_PARAMETER,
              "RegCreateKeyExW(NULL sub)");
        CHECK(RegCreateKeyExA(HKEY_CURRENT_USER, NULL, 0, NULL, 0, KEY_READ, NULL, &hout, NULL) == ERROR_INVALID_PARAMETER,
              "RegCreateKeyExA(NULL sub)");
        CHECK(RegCreateKeyExW(HKEY_CURRENT_USER, NULL, 0, NULL, 0, KEY_READ, NULL, NULL, NULL) == ERROR_BADKEY,
              "RegCreateKeyExW(NULL out) -> ERROR_BADKEY");
        CHECK(RegCreateKeyExA(HKEY_CURRENT_USER, NULL, 0, NULL, 0, KEY_READ, NULL, NULL, NULL) == ERROR_BADKEY,
              "RegCreateKeyExA(NULL out) -> ERROR_BADKEY");
        hout = NULL;
        CHECK(RegCreateKeyExW(HKEY_CURRENT_USER, L"", 0, NULL, 0, KEY_READ, NULL, &hout, NULL) == ERROR_SUCCESS && hout != NULL,
              "RegCreateKeyExW(empty sub)");
        if (hout) RegCloseKey(hout);
    }

    /* 5. NtOpenKeyEx REG_OPTION_BACKUP_RESTORE */
    {
        HKEY hk = NULL;
        CHECK(RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaW1252Bak", 0, NULL,
                              REG_OPTION_VOLATILE, KEY_ALL_ACCESS, NULL, &hk, NULL) == ERROR_SUCCESS, "create bak key");
        if (hk) RegCloseKey(hk);

        WCHAR nt_bak[256];
        swprintf(nt_bak, 256, L"\\Registry\\User\\%ls\\Software\\TitaniaW1252Bak", sid);
        OBJECT_ATTRIBUTES_ oa; UNICODE_STRING_ us;
        init_oa(&oa, &us, NULL, nt_bak, 0x40);

        BOOLEAN was_b = FALSE, was_r = FALSE;
        pRtlAdjustPrivilege(17 /* SeBackupPrivilege */, FALSE, FALSE, &was_b);
        pRtlAdjustPrivilege(18 /* SeRestorePrivilege */, FALSE, FALSE, &was_r);

        HANDLE nh = NULL;
        CHECK(pNtOpenKeyEx(&nh, KEY_QUERY_VALUE, &oa, REG_OPTION_BACKUP_RESTORE) == STATUS_ACCESS_DENIED,
              "NtOpenKeyEx BACKUP_RESTORE without priv");

        BOOLEAN dummy = FALSE;
        CHECK(pRtlAdjustPrivilege(17, TRUE, FALSE, &dummy) == STATUS_SUCCESS, "enable SeBackupPrivilege");
        nh = NULL;
        NTSTATUS st = pNtOpenKeyEx(&nh, KEY_QUERY_VALUE, &oa, REG_OPTION_BACKUP_RESTORE);
        CHECK(st == STATUS_SUCCESS && nh != NULL, "NtOpenKeyEx BACKUP_RESTORE with priv st=0x%lx", (long)st);
        if (nh) {
            UNICODE_STRING_ vn;
            WCHAR vname[] = L"BakVal";
            vn.Buffer = vname; vn.Length = (USHORT)(wcslen(vname) * 2); vn.MaximumLength = vn.Length + 2;
            DWORD d = 42;
            CHECK(pNtSetValueKey(nh, &vn, 0, REG_DWORD, &d, sizeof(d)) == STATUS_SUCCESS,
                  "NtSetValueKey on BACKUP_RESTORE handle opened with KEY_QUERY_VALUE");
            pNtClose(nh);
        }
        /* Even access == 0 works with REG_OPTION_BACKUP_RESTORE when privileged */
        nh = NULL;
        st = pNtOpenKeyEx(&nh, 0, &oa, REG_OPTION_BACKUP_RESTORE);
        CHECK(st == STATUS_SUCCESS && nh != NULL, "NtOpenKeyEx(access=0, BACKUP_RESTORE) st=0x%lx", (long)st);
        if (nh) pNtClose(nh);

        pRtlAdjustPrivilege(17, was_b, FALSE, &dummy);
        pRtlAdjustPrivilege(18, was_r, FALSE, &dummy);
        RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\TitaniaW1252Bak");
    }
}

int main(void)
{
    test_dos83();
    test_ldr_get_dll_path();
    test_search_path_actctx();
    test_search_path_mode();
    test_winrt_uri();
    test_registry_paths();

    if (g_fail) {
        fprintf(stderr, "WAVE_1252 FAIL (%d failures)\n", g_fail);
        return 1;
    }
    printf("WAVE_1252 OK\n");
    return 0;
}
