/*
 * Wave 916: Win11 10.0.26100 Oracle Pass 29 parity regression suite
 * (GetDesktopWindow HWND queries, DPI context, GetPointerDeviceProperties,
 *  GDI+ indexed graphics & UnitPixel arrow bounds, Shell/Shlwapi, WinINet,
 *  RtlQueryAtomInAtomTable, NtCreate{Directory,SymbolicLink}Object under
 *  DIRECTORY_QUERY root, QueryActCtxW root ulFileCount, CreateProcessAsUserA
 *  TokenImpersonation precedence, registry group SID, x64 RtlRestoreContext
 *  STATUS_LONGJUMP without CONTEXT_FLOATING_POINT).
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include <math.h>

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

static FARPROC gpa(const char *dll, const char *fn)
{
    HMODULE h = LoadLibraryA(dll);
    return h ? GetProcAddress(h, fn) : NULL;
}

typedef LONG NTSTATUS_;
typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } USTR_;
typedef struct { ULONG Length; HANDLE RootDirectory; USTR_ *ObjectName; ULONG Attributes; PVOID SD; PVOID SQOS; } OA_;

static void init_us(USTR_ *u, WCHAR *s)
{
    size_t n = wcslen(s);
    u->Length = (USHORT)(n * sizeof(WCHAR));
    u->MaximumLength = (USHORT)((n + 1) * sizeof(WCHAR));
    u->Buffer = s;
}

static void init_oa(OA_ *oa, HANDLE root, USTR_ *name, ULONG attr)
{
    memset(oa, 0, sizeof(*oa));
    oa->Length = sizeof(*oa);
    oa->RootDirectory = root;
    oa->ObjectName = name;
    oa->Attributes = attr;
}

static int run_self_child(const WCHAR *args, DWORD *out_ec)
{
    WCHAR self[MAX_PATH], cmd[MAX_PATH + 128];
    DWORD n = GetModuleFileNameW(NULL, self, MAX_PATH);
    if (!n || n >= MAX_PATH) return 0;
    swprintf(cmd, MAX_PATH + 128, L"\"%ls\" %ls", self, args);
    STARTUPINFOW si; PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si)); si.cb = sizeof(si);
    memset(&pi, 0, sizeof(pi));
    if (!CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) return 0;
    DWORD w = WaitForSingleObject(pi.hProcess, 5000);
    DWORD ec = 0xDEADFEEDu;
    int ok = (w == WAIT_OBJECT_0 && GetExitCodeProcess(pi.hProcess, &ec));
    if (w != WAIT_OBJECT_0) TerminateProcess(pi.hProcess, 1);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    if (ok && out_ec) *out_ec = ec;
    return ok;
}

/* 1. GetDesktopWindow() HWND queries */
static void test_desktop_hwnd(void)
{
    typedef HRESULT (WINAPI *fn_DwmGetAttr)(HWND, DWORD, PVOID, DWORD);
    typedef BOOL    (WINAPI *fn_GetWDA)(HWND, DWORD *);
    fn_DwmGetAttr pDwm = (fn_DwmGetAttr)gpa("dwmapi.dll", "DwmGetWindowAttribute");
    fn_GetWDA pWDA = (fn_GetWDA)gpa("user32.dll", "GetWindowDisplayAffinity");
    HWND desk = GetDesktopWindow();
    CHECK(desk != NULL, "GetDesktopWindow");

    SetLastError(0);
    HMENU hm = GetMenu(desk);
    CHECK(hm == NULL && GetLastError() == 0, "GetMenu(desktop) hm=%p gle=%lu", (void *)hm, GetLastError());

    WINDOWINFO wi; memset(&wi, 0, sizeof(wi)); wi.cbSize = sizeof(wi);
    SetLastError(0);
    BOOL bwi = GetWindowInfo(desk, &wi);
    CHECK(bwi && GetLastError() == 0 && wi.atomWindowType == 0x8001,
          "GetWindowInfo(desktop) ok=%d gle=%lu atom=0x%x", bwi, GetLastError(), wi.atomWindowType);

    WCHAR cw[64] = {0};
    SetLastError(0);
    int cnw = GetClassNameW(desk, cw, 64);
    CHECK(cnw == 6 && wcscmp(cw, L"#32769") == 0 && GetLastError() == 0, "GetClassNameW(desktop)=%d", cnw);

    char ca[64] = {0};
    SetLastError(0);
    int cna = GetClassNameA(desk, ca, 64);
    CHECK(cna == 6 && strcmp(ca, "#32769") == 0 && GetLastError() == 0, "GetClassNameA(desktop)=%d", cna);

    WCHAR rcw[64] = {0};
    SetLastError(0);
    UINT rnw = RealGetWindowClassW(desk, rcw, 64);
    CHECK(rnw == 6 && wcscmp(rcw, L"#32769") == 0 && GetLastError() == 0, "RealGetWindowClassW(desktop)=%u", rnw);

    if (pWDA) {
        DWORD aff = 0xDEAD;
        SetLastError(0);
        BOOL bw = pWDA(desk, &aff);
        CHECK(!bw && GetLastError() == ERROR_INVALID_PARAMETER,
              "GetWindowDisplayAffinity(desktop) ok=%d gle=%lu", bw, GetLastError());
    }
    if (pDwm) {
        DWORD clk = 0xDEAD;
        HRESULT h1 = pDwm(desk, 14 /* DWMWA_CLOAKED */, &clk, sizeof(clk));
        CHECK(h1 == S_OK && clk == 0, "DWMWA_CLOAKED(desktop)=0x%lx", (unsigned long)h1);
        RECT efb = {0};
        HRESULT h2 = pDwm(desk, 9 /* DWMWA_EXTENDED_FRAME_BOUNDS */, &efb, sizeof(efb));
        CHECK(h2 == (HRESULT)0x80070006u, "DWMWA_EXTENDED_FRAME_BOUNDS(desktop)=0x%lx", (unsigned long)h2);
    }
}

/* 2. SetProcessDpiAwarenessContext & GetPointerDeviceProperties */
static void test_dpi_and_pointer(void)
{
    DWORD r1 = 0, r2 = 0;
    CHECK(run_self_child(L"--dpi 80000012", &r1), "child --dpi 80000012");
    /* valid and set, but the thread's context is not the value without its top bit (Windows 10.0.26100: this test's
     * old line 132, both architectures: r1=0xc0000000) */
    CHECK(r1 == 0xC0000000u, "DPI 0x80000012 r1=0x%08lx", (unsigned long)r1);
    CHECK(run_self_child(L"--dpi 0001ff11", &r2), "child --dpi 0001ff11");
    CHECK(!(r2 & 0x80000000u) && !(r2 & 0x40000000u) && (r2 & 0x1FFFFFFFu) == ERROR_INVALID_PARAMETER,
          "DPI 0x1ff11 r2=0x%08lx", (unsigned long)r2);

    typedef BOOL (WINAPI *fn_GPDP)(HANDLE, UINT32 *, void *);
    fn_GPDP pGPDP = (fn_GPDP)gpa("user32.dll", "GetPointerDeviceProperties");
    if (pGPDP) {
        SetLastError(0);
        BOOL b1 = pGPDP((HANDLE)(uintptr_t)0x1234u, NULL, NULL);
        CHECK(!b1 && GetLastError() == ERROR_INVALID_PARAMETER, "GPDP null count gle=%lu", GetLastError());
        SetLastError(0);
        BOOL b2 = pGPDP((HANDLE)(uintptr_t)0x1234u, (UINT32 *)(uintptr_t)0x10u, NULL);
        CHECK(!b2 && GetLastError() == ERROR_INVALID_HANDLE, "GPDP bad handle gle=%lu", GetLastError());
    }
}

/* 3. GDI+ indexed Graphics context + UnitPixel arrow-anchor path bounds */
static void test_gdiplus(void)
{
    typedef struct { UINT32 ver; void *cb; BOOL no_bg, no_ext; INT p; } GSI;
    typedef struct { float X, Y, W, H; } RF;
    typedef int (WINAPI *fn_Start)(ULONG_PTR *, const GSI *, void *);
    typedef void (WINAPI *fn_Shut)(ULONG_PTR);
    typedef int (WINAPI *fn_CrBm)(int, int, int, int, unsigned char *, void **);
    typedef int (WINAPI *fn_GetGfx)(void *, void **);
    typedef int (WINAPI *fn_Del)(void *);
    typedef int (WINAPI *fn_CrPath)(int, void **);
    typedef int (WINAPI *fn_AddLine)(void *, float, float, float, float);
    typedef int (WINAPI *fn_CrPen)(DWORD, float, int, void **);
    typedef int (WINAPI *fn_SetCap)(void *, int);
    typedef int (WINAPI *fn_CrMat)(float, float, float, float, float, float, void **);
    typedef int (WINAPI *fn_Bnds)(void *, RF *, void *, void *);

    fn_Start pStart = (fn_Start)gpa("gdiplus.dll", "GdiplusStartup");
    fn_Shut pShut = (fn_Shut)gpa("gdiplus.dll", "GdiplusShutdown");
    fn_CrBm pBm = (fn_CrBm)gpa("gdiplus.dll", "GdipCreateBitmapFromScan0");
    fn_GetGfx pGfx = (fn_GetGfx)gpa("gdiplus.dll", "GdipGetImageGraphicsContext");
    fn_Del pDelG = (fn_Del)gpa("gdiplus.dll", "GdipDeleteGraphics");
    fn_Del pDisp = (fn_Del)gpa("gdiplus.dll", "GdipDisposeImage");
    fn_CrPath pPath = (fn_CrPath)gpa("gdiplus.dll", "GdipCreatePath");
    fn_AddLine pLine = (fn_AddLine)gpa("gdiplus.dll", "GdipAddPathLine");
    fn_CrPen pPen = (fn_CrPen)gpa("gdiplus.dll", "GdipCreatePen1");
    fn_SetCap pCap = (fn_SetCap)gpa("gdiplus.dll", "GdipSetPenEndCap");
    fn_CrMat pMat = (fn_CrMat)gpa("gdiplus.dll", "GdipCreateMatrix2");
    fn_Bnds pBnds = (fn_Bnds)gpa("gdiplus.dll", "GdipGetPathWorldBounds");
    fn_Del pDelP = (fn_Del)gpa("gdiplus.dll", "GdipDeletePath");
    fn_Del pDelPen = (fn_Del)gpa("gdiplus.dll", "GdipDeletePen");
    fn_Del pDelM = (fn_Del)gpa("gdiplus.dll", "GdipDeleteMatrix");

    const int fmts[3] = { 0x00030101, 0x00030402, 0x00030803 };
    for (int ver = 1; ver <= 2; ver++) {
        ULONG_PTR tok = 0; GSI si = { (UINT32)ver, NULL, FALSE, FALSE, 0 };
        CHECK(pStart(&tok, &si, NULL) == 0, "GdiplusStartup v%d", ver);
        for (int i = 0; i < 3; i++) {
            void *bm = NULL, *g = NULL;
            CHECK(pBm(8, 8, 0, fmts[i], NULL, &bm) == 0 && bm, "create indexed fmt %d", i);
            int st = pGfx(bm, &g);
            CHECK(st == 0 && g != NULL, "GdipGetImageGraphicsContext v%d fmt %d st=%d", ver, i, st);
            if (g) pDelG(g);
            if (bm) pDisp(bm);
        }
        if (ver == 1) {
            void *path = NULL, *pen = NULL, *mat = NULL; RF rc = {0};
            pPath(0, &path); pLine(path, 0.0f, 0.0f, 100.0f, 0.0f);
            pPen(0xFF000000u, 10.0f, 2 /* UnitPixel */, &pen);
            pCap(pen, 0x14 /* LineCapArrowAnchor */);
            pMat(2.0f, 0.5f, 0.5f, 3.0f, 0.0f, 0.0f, &mat);
            int st = pBnds(path, &rc, mat, pen);
            CHECK(st == 0 && fabsf(rc.X - (-24.0f)) < 0.05f && fabsf(rc.Y - (-24.0f)) < 0.05f &&
                  fabsf(rc.W - 248.0f) < 0.05f && fabsf(rc.H - 98.0f) < 0.05f,
                  "path bounds st=%d rc=%.1f,%.1f,%.1f,%.1f", st, rc.X, rc.Y, rc.W, rc.H);
            pDelM(mat); pDelPen(pen); pDelP(path);
        }
        pShut(tok);
    }
}

/* 4. Shell32, Shlwapi, WinINet */
static void test_shell_wininet(void)
{
    typedef struct { HICON hIcon; int iIcon; DWORD dwAttr; WCHAR dn[MAX_PATH]; WCHAR tn[80]; } SFIW;
    typedef DWORD_PTR (WINAPI *fn_SHGFIW)(LPCWSTR, DWORD, SFIW *, UINT, UINT);
    typedef HRESULT (WINAPI *fn_RelTR)(void);
    typedef HPALETTE (WINAPI *fn_Pal)(HDC);
    typedef HRESULT (WINAPI *fn_RVT)(LPCWSTR, DWORD);
    typedef BOOL (WINAPI *fn_ITST)(LPCSTR, SYSTEMTIME *, DWORD);

    fn_SHGFIW pGFI = (fn_SHGFIW)gpa("shell32.dll", "SHGetFileInfoW");
    SFIW s0, s1, s2; memset(&s0, 0, sizeof(s0)); memset(&s1, 0, sizeof(s1)); memset(&s2, 0, sizeof(s2));
    CHECK(pGFI(L"", 0, &s0, sizeof(s0), 0) == 1, "SHGetFileInfoW empty flags=0");
    CHECK(pGFI(L"", 0, &s1, sizeof(s1), 0x200u) == 1 && s1.dn[0] != 0, "SHGetFileInfoW empty DISPLAYNAME");
    CHECK(pGFI(L"", 0, &s2, sizeof(s2), 0x400u) == 1 && s2.tn[0] != 0, "SHGetFileInfoW empty TYPENAME");

    fn_RelTR pRel = (fn_RelTR)gpa("shlwapi.dll", "SHReleaseThreadRef");
    SetLastError(0x55);
    CHECK(pRel() == S_FALSE && GetLastError() == 0, "SHReleaseThreadRef none -> S_FALSE");

    fn_Pal pPal = (fn_Pal)gpa("shlwapi.dll", "SHCreateShellPalette");
    SetLastError(0);
    HPALETTE hp = pPal((HDC)(uintptr_t)0x1234u);
    DWORD gle = GetLastError();
    CHECK(hp != NULL && gle == ERROR_INVALID_HANDLE, "SHCreateShellPalette bad hdc hp=%p gle=%lu", (void *)hp, gle);
    if (hp) DeleteObject(hp);

    fn_RVT pRVT = (fn_RVT)gpa("shlwapi.dll", "SHRegisterValidateTemplate");
    SetLastError(0x55);
    CHECK(pRVT(L"C:\\nonexistent_w916.html", 0) == S_FALSE && GetLastError() == 0, "SHRegisterValidateTemplate flags=0");

    fn_ITST pITST = (fn_ITST)gpa("wininet.dll", "InternetTimeToSystemTimeA");
    SYSTEMTIME st; memset(&st, 0, sizeof(st));
    SetLastError(0);
    CHECK(pITST("Fr", &st, 0) && GetLastError() == 0 && st.wDayOfWeek == 5, "InternetTimeToSystemTimeA(Fr)");
    SetLastError(0);
    CHECK(!pITST("garbage", &st, 0) && GetLastError() == ERROR_INVALID_PARAMETER, "InternetTimeToSystemTimeA(garbage)");
}

/* 5. NT Atom, ObjectDir, ActCtx, Security */
static void test_nt_actctx_sec(void)
{
    typedef NTSTATUS_ (NTAPI *fn_CrAt)(ULONG, PVOID *);
    typedef NTSTATUS_ (NTAPI *fn_DesAt)(PVOID);
    typedef NTSTATUS_ (NTAPI *fn_AddAt)(PVOID, PCWSTR, PUSHORT);
    typedef NTSTATUS_ (NTAPI *fn_QryAt)(PVOID, USHORT, PULONG, PULONG, PWSTR, PULONG);
    fn_CrAt pCrAt = (fn_CrAt)gpa("ntdll.dll", "RtlCreateAtomTable");
    fn_DesAt pDesAt = (fn_DesAt)gpa("ntdll.dll", "RtlDestroyAtomTable");
    fn_AddAt pAddAt = (fn_AddAt)gpa("ntdll.dll", "RtlAddAtomToAtomTable");
    fn_QryAt pQryAt = (fn_QryAt)gpa("ntdll.dll", "RtlQueryAtomInAtomTable");
    PVOID tbl = NULL; USHORT a = 0; ULONG ref = 0xDEAD, pin = 0xDEAD;
    CHECK(pCrAt(37, &tbl) == 0 && pAddAt(tbl, L"w916_atom", &a) == 0, "atom add");
    NTSTATUS_ st = pQryAt(tbl, a, &ref, &pin, NULL, NULL);
    CHECK(st == (NTSTATUS_)0xC0000005u && ref == 0xDEAD && pin == 0xDEAD,
          "RtlQueryAtomInAtomTable NULL len st=0x%lx ref=%lu pin=%lu", (unsigned long)st, ref, pin);
    pDesAt(tbl);

    typedef NTSTATUS_ (NTAPI *fn_CrDir)(PHANDLE, ACCESS_MASK, OA_ *);
    typedef NTSTATUS_ (NTAPI *fn_OpDir)(PHANDLE, ACCESS_MASK, OA_ *);
    typedef NTSTATUS_ (NTAPI *fn_CrSym)(PHANDLE, ACCESS_MASK, OA_ *, USTR_ *);
    fn_CrDir pCrDir = (fn_CrDir)gpa("ntdll.dll", "NtCreateDirectoryObject");
    fn_OpDir pOpDir = (fn_OpDir)gpa("ntdll.dll", "NtOpenDirectoryObject");
    fn_CrSym pCrSym = (fn_CrSym)gpa("ntdll.dll", "NtCreateSymbolicLinkObject");
    WCHAR rname[96]; swprintf(rname, 96, L"\\BaseNamedObjects\\tt_w916_dir_%lu", (unsigned long)GetCurrentProcessId());
    USTR_ rus; OA_ roa; init_us(&rus, rname); init_oa(&roa, NULL, &rus, 0x40u);
    HANDLE hrw = NULL, hq = NULL, hsub = NULL, hsym = NULL;
    CHECK(pCrDir(&hrw, 0x000Fu, &roa) == 0 && pOpDir(&hq, 0x0001u, &roa) == 0, "create/open dir");
    WCHAR sdn[] = L"sub_dir", ssn[] = L"sub_sym", tgt[] = L"\\BaseNamedObjects";
    USTR_ dus, sus, tus; OA_ doa, soa;
    init_us(&dus, sdn); init_oa(&doa, hq, &dus, 0x40u);
    init_us(&sus, ssn); init_us(&tus, tgt); init_oa(&soa, hq, &sus, 0x40u);
    CHECK(pCrDir(&hsub, 0x000Fu, &doa) == 0 && hsub != NULL, "NtCreateDirectoryObject under QUERY root");
    CHECK(pCrSym(&hsym, 0x0001u, &soa, &tus) == 0 && hsym != NULL, "NtCreateSymbolicLinkObject under QUERY root");
    if (hsym) CloseHandle(hsym);
    if (hsub) CloseHandle(hsub);
    if (hq) CloseHandle(hq);
    if (hrw) CloseHandle(hrw);

    /* ActCtx root assembly ulFileCount == 0 in class 3 */
    WCHAR td[MAX_PATH], mp[MAX_PATH];
    GetTempPathW(MAX_PATH, td);
    swprintf(mp, MAX_PATH, L"%ls\\w916_%lu.manifest", td, (unsigned long)GetCurrentProcessId());
    static const char xml[] =
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\r\n"
        "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">\r\n"
        "  <assemblyIdentity type=\"win32\" name=\"tt.w916.test\" version=\"1.0.0.0\"/>\r\n"
        "  <file name=\"w916_dummy.dll\"/>\r\n</assembly>\r\n";
    HANDLE hf = CreateFileW(mp, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    DWORD wr = 0; WriteFile(hf, xml, (DWORD)(sizeof(xml) - 1), &wr, NULL); CloseHandle(hf);
    ACTCTXW ac; memset(&ac, 0, sizeof(ac)); ac.cbSize = sizeof(ac); ac.lpSource = mp;
    HANDLE hact = CreateActCtxW(&ac);
    CHECK(hact != INVALID_HANDLE_VALUE, "CreateActCtxW");
    if (hact != INVALID_HANDLE_VALUE) {
        BYTE qb[2048] = {0}; DWORD idx = 1; SIZE_T wlen = 0;
        CHECK(QueryActCtxW(0, hact, &idx, 3, qb, sizeof(qb), &wlen), "QueryActCtxW cls3");
        ACTIVATION_CONTEXT_ASSEMBLY_DETAILED_INFORMATION *di = (ACTIVATION_CONTEXT_ASSEMBLY_DETAILED_INFORMATION *)qb;
        CHECK(di->lpAssemblyDirectoryName == NULL && di->ulFileCount == 0, "ActCtx root ulFileCount=%lu", di->ulFileCount);
        ReleaseActCtx(hact);
    }
    DeleteFileW(mp);

    /* CreateProcessAsUserA TokenImpersonation: nonexistent -> ERROR_FILE_NOT_FOUND, existing -> ERROR_BAD_TOKEN_TYPE */
    HANDLE htok = NULL, himp = NULL;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY, &htok), "OpenProcessToken");
    CHECK(DuplicateTokenEx(htok, MAXIMUM_ALLOWED, NULL, SecurityImpersonation, TokenImpersonation, &himp), "DuplicateTokenEx");
    STARTUPINFOA sia; PROCESS_INFORMATION pi; memset(&sia, 0, sizeof(sia)); sia.cb = sizeof(sia); memset(&pi, 0, sizeof(pi));
    char bad_cmd[] = "w916_nonexistent_dummy.exe";
    SetLastError(0);
    CHECK(!CreateProcessAsUserA(himp, NULL, bad_cmd, NULL, NULL, FALSE, 0, NULL, NULL, &sia, &pi) &&
          GetLastError() == ERROR_FILE_NOT_FOUND, "CPAU imp nonexistent gle=%lu", GetLastError());
    char self_a[MAX_PATH]; GetModuleFileNameA(NULL, self_a, MAX_PATH);
    SetLastError(0);
    CHECK(!CreateProcessAsUserA(himp, self_a, NULL, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &sia, &pi) &&
          GetLastError() == ERROR_BAD_TOKEN_TYPE, "CPAU imp existing gle=%lu", GetLastError());
    CloseHandle(himp); CloseHandle(htok);

    /* GetNamedSecurityInfoA MACHINE\Software group SID == S-1-5-18 */
    typedef DWORD (WINAPI *fn_GNSIA)(LPCSTR, DWORD, SECURITY_INFORMATION, PSID *, PSID *, PACL *, PACL *, PSECURITY_DESCRIPTOR *);
    fn_GNSIA pGNSI = (fn_GNSIA)gpa("advapi32.dll", "GetNamedSecurityInfoA");
    PSID pGrp = NULL; PSECURITY_DESCRIPTOR pSD = NULL;
    DWORD rc = pGNSI("MACHINE\\Software", 4, GROUP_SECURITY_INFORMATION, NULL, &pGrp, NULL, NULL, &pSD);
    CHECK(rc == ERROR_SUCCESS && pGrp && IsWellKnownSid(pGrp, WinLocalSystemSid), "MACHINE\\Software group == SYSTEM");
    if (pSD) LocalFree(pSD);
}

#if defined(_WIN64)
typedef struct DECLSPEC_ALIGN(16) { uint64_t Lo, Hi; } XMM128_;
typedef struct DECLSPEC_ALIGN(16) {
    uint64_t Frame, Rbx, Rsp, Rbp, Rsi, Rdi, R12, R13, R14, R15, Rip;
    uint32_t MxCsr; uint16_t FpCsr, Spare;
    XMM128_ Xmm[10];
} JB64_;

__attribute__((noinline))
static void test_x64_longjump_no_fp(void)
{
    typedef VOID (NTAPI *fn_Restore)(PCONTEXT, PEXCEPTION_RECORD);
    fn_Restore pRestore = (fn_Restore)gpa("ntdll.dll", "RtlRestoreContext");
    static CONTEXT s_cap, s_after, s_ctx;
    static DECLSPEC_ALIGN(16) JB64_ s_jb;
    static EXCEPTION_RECORD s_er;
    static volatile int s_phase;
    s_phase = 0;
    RtlCaptureContext(&s_cap);
    if (s_phase == 0) {
        s_phase = 1;
        memset(&s_jb, 0, sizeof(s_jb));
        s_jb.Rbx = s_cap.Rbx; s_jb.Rsp = s_cap.Rsp; s_jb.Rbp = s_cap.Rbp;
        s_jb.Rsi = s_cap.Rsi; s_jb.Rdi = s_cap.Rdi;
        s_jb.R12 = s_cap.R12; s_jb.R13 = s_cap.R13; s_jb.R14 = s_cap.R14; s_jb.R15 = s_cap.R15;
        s_jb.Rip = s_cap.Rip;
        s_jb.MxCsr = 0x1F81u; s_jb.FpCsr = 0x027Fu;
        s_jb.Xmm[0].Lo = 0x1122334455667788ULL; s_jb.Xmm[0].Hi = 0x99AABBCCDDEEFF00ULL;
        memcpy(&s_jb.Xmm[1], &s_cap.Xmm7, 9 * sizeof(XMM128_));
        s_ctx = s_cap;
        s_ctx.ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER; /* omit CONTEXT_FLOATING_POINT */
        memset(&s_er, 0, sizeof(s_er));
        s_er.ExceptionCode = 0x80000026u;
        s_er.NumberParameters = 1;
        s_er.ExceptionInformation[0] = (ULONG_PTR)&s_jb;
        pRestore(&s_ctx, &s_er);
    } else if (s_phase == 1) {
        s_phase = 2;
        RtlCaptureContext(&s_after);
    }
    int xmm_loaded = (s_after.Xmm6.Low == 0x1122334455667788ULL && s_after.Xmm6.High == 0x99AABBCCDDEEFF00ULL);
    CHECK(!xmm_loaded && s_after.MxCsr != 0x1F81u,
          "STATUS_LONGJUMP without CONTEXT_FLOATING_POINT loaded=%d mx=0x%lx", xmm_loaded, (unsigned long)s_after.MxCsr);
}
#endif

int main(int argc, char **argv)
{
    if (argc >= 3 && strcmp(argv[1], "--dpi") == 0) {
        typedef BOOL (WINAPI *fn_D)(void *);
        typedef HANDLE (WINAPI *fn_GetD)(void);
        fn_D pSet = (fn_D)gpa("user32.dll", "SetProcessDpiAwarenessContext");
        fn_D pVal = (fn_D)gpa("user32.dll", "IsValidDpiAwarenessContext");
        fn_GetD pGet = (fn_GetD)gpa("user32.dll", "GetThreadDpiAwarenessContext");
        uintptr_t v = (uintptr_t)strtoull(argv[2], NULL, 16);
        BOOL iv = pVal ? pVal((void *)v) : FALSE;
        SetLastError(0);
        BOOL ok = pSet ? pSet((void *)v) : FALSE;
        DWORD gle = GetLastError();
        BOOL stripped = (pGet && pGet() == (HANDLE)(uintptr_t)(v & ~0x80000000u));
        return (int)((iv ? 0x80000000u : 0u) | (ok ? 0x40000000u : 0u) | (stripped ? 0x20000000u : 0u) | (gle & 0x1FFFFFFFu));
    }
    test_desktop_hwnd();
    test_dpi_and_pointer();
    test_gdiplus();
    test_shell_wininet();
    test_nt_actctx_sec();
#if defined(_WIN64)
    test_x64_longjump_no_fp();
#endif
    if (g_fails) {
        fprintf(stderr, "WAVE_916 FAILED (%d)\n", g_fails);
        return 1;
    }
    printf("WAVE_916 OK\n");
    return 0;
}
