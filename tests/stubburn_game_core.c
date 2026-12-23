/*
 * tests/stubburn_game_core.c: the last P1 game-core and video "stubs" (docs/missing p1-8, p1-4), x64 and x86.
 * Windows 11 26100 answers (oracle matrix / surface / pass 28):
 *   - GdiComment records EMR_GDICOMMENT into an EMF DC; TRUE for any other DC, even NULL or made-up ones.
 *   - UpdateICMRegKeyA/W: FALSE + ERROR_NOT_SUPPORTED always; no plain UpdateICMRegKey export.
 *   - No kernel32 ConsoleSubst, no ole32 CoGetState; CreateSocketHandle/Get/SetHandleContext only on x86
 *     (NULL/0/FALSE + ERROR_CALL_NOT_IMPLEMENTED).
 *   - DwmEnableComposition: S_OK for any action. ImmReleaseContext: TRUE for anything.
 *   - CLIPFORMAT_UserFree: nothing to free. CoSetState: S_OK, no AddRef/Release. CoInitialize ignores pvReserved.
 *   - WMCreateBackupRestorer(Private): NS_E_DRM_INVALID_APPLICATION, out untouched.
 *   - SHInvokePrinterCommandA/W: bad action/name -> ERROR_INVALID_PARAMETER, unknown printer -> OpenPrinter's
 *     ERROR_INVALID_PRINTER_NAME, NETINSTALL connects, actions without a UI here -> ERROR_NOT_SUPPORTED.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <winspool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int fails;
#define CHK(c, ...) do { if (!(c)) { printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fails++; } } while (0)

static void *fn(const char *dll, const char *name)
{
    HMODULE h = LoadLibraryA(dll);
    return h ? (void *)GetProcAddress(h, name) : NULL;
}
static const BYTE *bad_ptr(void) { return (const BYTE *)(uintptr_t)0x1000u; }

/* the first EMR_GDICOMMENT of an EMF, or NULL */
static const DWORD *find_comment(const BYTE *b, UINT n)
{
    for (UINT off = 0; off + 8 <= n;) {
        const DWORD *r = (const DWORD *)(b + off);
        if (r[1] < 8 || r[1] > n - off) return NULL;
        if (r[0] == 70 /* EMR_GDICOMMENT */) return r;
        off += r[1];
    }
    return NULL;
}

static void test_gdicomment(void)
{
    static const BYTE data[5] = { 'h', 'e', 'l', 'l', 'o' };
    CHK(GdiComment(NULL, 5, data), "NULL DC");
    CHK(GdiComment((HDC)(uintptr_t)0xdead0, 0, NULL), "made-up DC");
    HDC mem = CreateCompatibleDC(NULL);
    CHK(GdiComment(mem, 5, data) && GdiComment(mem, 5, bad_ptr()), "memory DC ignores the data");
    DeleteDC(mem);
    HDC wmf = CreateMetaFileW(NULL);
    CHK(GdiComment(wmf, 5, data), "WMF DC");
    DeleteMetaFile(CloseMetaFile(wmf));

    HDC emf = CreateEnhMetaFileW(NULL, NULL, NULL, NULL);
    CHK(emf != NULL, "CreateEnhMetaFileW");
    SetLastError(0xdeadbeef);
    CHK(!GdiComment(emf, 4, NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "EMF NULL data gle=%lu", GetLastError());
    SetLastError(0xdeadbeef);
    CHK(!GdiComment(emf, 4, bad_ptr()) && GetLastError() == ERROR_INVALID_PARAMETER, "EMF unreadable data gle=%lu", GetLastError());
    CHK(GdiComment(emf, 5, data), "EMF comment");
    HENHMETAFILE h = CloseEnhMetaFile(emf);
    UINT n = GetEnhMetaFileBits(h, 0, NULL);
    BYTE buf[4096];
    CHK(n > 0 && n <= sizeof(buf) && GetEnhMetaFileBits(h, n, buf) == n, "bits n=%u", n);
    const DWORD *r = n <= sizeof(buf) ? find_comment(buf, n) : NULL;
    CHK(r && r[1] == 20 && r[2] == 5 && !memcmp(r + 3, data, 5) && !((const BYTE *)(r + 3))[5], "record");
    CHK(r && !find_comment((const BYTE *)r + r[1], n - (UINT)((const BYTE *)r - buf) - r[1]), "only the valid call recorded");
    DeleteEnhMetaFile(h);

    emf = CreateEnhMetaFileW(NULL, NULL, NULL, NULL);
    CHK(GdiComment(emf, 0, NULL), "empty comment");
    h = CloseEnhMetaFile(emf);
    n = GetEnhMetaFileBits(h, sizeof(buf), buf);
    r = n ? find_comment(buf, n) : NULL;
    CHK(r && r[1] == 12 && r[2] == 0, "empty record");
    DeleteEnhMetaFile(h);
}

static void test_icm_console_handles(void)
{
    typedef BOOL (WINAPI *icmw_t)(DWORD, WCHAR *, WCHAR *, UINT);
    typedef BOOL (WINAPI *icma_t)(DWORD, char *, char *, UINT);
    icmw_t w = (icmw_t)fn("gdi32.dll", "UpdateICMRegKeyW");
    icma_t a = (icma_t)fn("gdi32.dll", "UpdateICMRegKeyA");
    CHK(w && a && !fn("gdi32.dll", "UpdateICMRegKey"), "UpdateICMRegKey exports");
    if (w && a) {
        WCHAR f[] = L"sRGB Color Space Profile.icm";
        char fa[] = "sRGB Color Space Profile.icm";
        SetLastError(0);
        CHK(!w(0, NULL, f, 1 /* ICM_ADDPROFILE */) && GetLastError() == ERROR_NOT_SUPPORTED, "W gle=%lu", GetLastError());
        SetLastError(0);
        CHK(!w(0, NULL, NULL, 0) && GetLastError() == ERROR_NOT_SUPPORTED, "W zero");
        SetLastError(0);
        CHK(!a(0, NULL, fa, 3 /* ICM_QUERYPROFILE */) && GetLastError() == ERROR_NOT_SUPPORTED, "A gle=%lu", GetLastError());
        SetLastError(0);
        CHK(!a(0, (char *)bad_ptr(), (char *)bad_ptr(), 0xffff) && GetLastError() == ERROR_NOT_SUPPORTED, "A misuse");
    }
    CHK(!fn("kernel32.dll", "ConsoleSubst"), "ConsoleSubst exported");

    typedef HANDLE (WINAPI *csh_t)(void);
    typedef DWORD (WINAPI *ghc_t)(HANDLE);
    typedef BOOL (WINAPI *shc_t)(HANDLE, DWORD);
    csh_t csh = (csh_t)fn("kernel32.dll", "CreateSocketHandle");
    ghc_t ghc = (ghc_t)fn("kernel32.dll", "GetHandleContext");
    shc_t shc = (shc_t)fn("kernel32.dll", "SetHandleContext");
#ifdef _WIN64
    CHK(!csh && !ghc && !shc, "x64 has no Win9x handle-context exports");
#else
    CHK(csh && ghc && shc, "x86 handle-context exports");
    if (csh && ghc && shc) {
        SetLastError(0);
        CHK(csh() == NULL && GetLastError() == ERROR_CALL_NOT_IMPLEMENTED, "CreateSocketHandle");
        SetLastError(0);
        CHK(!shc(GetCurrentProcess(), 1) && GetLastError() == ERROR_CALL_NOT_IMPLEMENTED, "SetHandleContext");
        SetLastError(0);
        CHK(ghc(GetCurrentProcess()) == 0 && GetLastError() == ERROR_CALL_NOT_IMPLEMENTED, "GetHandleContext");
    }
#endif
}

static void test_dwm_imm(void)
{
    typedef HRESULT (WINAPI *dec_t)(UINT);
    dec_t dec = (dec_t)fn("dwmapi.dll", "DwmEnableComposition");
    CHK(dec != NULL, "DwmEnableComposition");
    if (dec) CHK(dec(0) == S_OK && dec(1) == S_OK && dec(0x7fffffff) == S_OK, "DwmEnableComposition S_OK");

    typedef HANDLE (WINAPI *icc_t)(void);
    typedef BOOL (WINAPI *irc_t)(HWND, HANDLE);
    typedef BOOL (WINAPI *idc_t)(HANDLE);
    icc_t cc = (icc_t)fn("imm32.dll", "ImmCreateContext");
    irc_t rc = (irc_t)fn("imm32.dll", "ImmReleaseContext");
    idc_t dc = (idc_t)fn("imm32.dll", "ImmDestroyContext");
    CHK(cc && rc && dc, "imm32 exports");
    if (cc && rc && dc) {
        CHK(rc(NULL, NULL) && rc((HWND)(uintptr_t)0xdead0, (HANDLE)(uintptr_t)0xbad0), "ImmReleaseContext junk");
        HANDLE c = cc();
        CHK(c && rc(NULL, c) && rc(NULL, c), "ImmReleaseContext keeps no count");
        CHK(c && dc(c), "context still alive after release");
    }
}

typedef struct { void **vtbl; LONG refs; } unk_t;
static HRESULT WINAPI unk_qi(unk_t *u, REFIID r, void **o) { (void)u; (void)r; *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI unk_ar(unk_t *u) { return (ULONG)InterlockedIncrement(&u->refs); }
static ULONG WINAPI unk_rl(unk_t *u) { return (ULONG)InterlockedDecrement(&u->refs); }

static void test_com(void)
{
    typedef void (WINAPI *uf_t)(ULONG *, WORD *);
    uf_t uf = (uf_t)fn("ole32.dll", "CLIPFORMAT_UserFree"), uf2 = (uf_t)fn("combase.dll", "CLIPFORMAT_UserFree");
    CHK(uf && uf2, "CLIPFORMAT_UserFree exports");
    if (uf && uf2) {
        ULONG flags = 0x20002 /* MSHCTX_DIFFERENTMACHINE, NDR */;
        WORD cf = CF_TEXT;
        uf(&flags, &cf);
        uf2(NULL, NULL);
        uf((ULONG *)bad_ptr(), (WORD *)bad_ptr());
        CHK(flags == 0x20002 && cf == CF_TEXT, "UserFree touched its arguments");
    }

    typedef HRESULT (WINAPI *ss_t)(IUnknown *);
    ss_t ss = (ss_t)fn("ole32.dll", "CoSetState");
    CHK(ss && !fn("ole32.dll", "CoGetState"), "CoSetState yes, CoGetState no");
    void *vt[3] = { (void *)unk_qi, (void *)unk_ar, (void *)unk_rl };
    unk_t u = { vt, 1 };
    if (ss) {
        CHK(ss((IUnknown *)&u) == S_OK && u.refs == 1, "CoSetState without COM");
        CHK(ss((IUnknown *)bad_ptr()) == S_OK && ss(NULL) == S_OK, "CoSetState junk");
    }

    /* CoInitialize: pvReserved (an IMalloc in 16-bit OLE) has to be NULL (Windows 11, stubburn_game_core:175/176) */
    CHK(CoInitialize((void *)(uintptr_t)1) == E_INVALIDARG, "CoInitialize(reserved)");
    CHK(CoInitialize(NULL) == S_OK, "CoInitialize");
    CHK(CoInitialize(NULL) == S_FALSE, "CoInitialize again");
    CHK(CoInitializeEx(NULL, COINIT_MULTITHREADED) == RPC_E_CHANGED_MODE, "STA entered");
    if (ss) CHK(ss((IUnknown *)&u) == S_OK && u.refs == 1, "CoSetState in an STA");
    CoUninitialize();
    CoUninitialize();
}

static void test_wmvcore(void)
{
    typedef HRESULT (WINAPI *br_t)(IUnknown *, void **);
    br_t br = (br_t)fn("wmvcore.dll", "WMCreateBackupRestorer"), brp = (br_t)fn("wmvcore.dll", "WMCreateBackupRestorerPrivate");
    CHK(br && brp, "wmvcore exports");
    if (br && brp) {
        void *out = (void *)(uintptr_t)0x1234;
        CHK(br(NULL, NULL) == (HRESULT)0xC00D271D, "NULL out");
        CHK(br(NULL, &out) == (HRESULT)0xC00D271D && out == (void *)(uintptr_t)0x1234, "out untouched");
        CHK(brp((IUnknown *)bad_ptr(), &out) == (HRESULT)0xC00D271D && out == (void *)(uintptr_t)0x1234, "Private");
    }
}

static void test_printer_command(void)
{
    typedef BOOL (WINAPI *ipw_t)(HWND, UINT, const WCHAR *, const WCHAR *, BOOL);
    typedef BOOL (WINAPI *ipa_t)(HWND, UINT, const char *, const char *, BOOL);
    ipw_t w = (ipw_t)fn("shell32.dll", "SHInvokePrinterCommandW");
    ipa_t a = (ipa_t)fn("shell32.dll", "SHInvokePrinterCommandA");
    CHK(w && a, "SHInvokePrinterCommand exports");
    if (!w || !a) return;
    const WCHAR *pdf = L"Microsoft Print to PDF";
#define GLE_IS(call, e) (SetLastError(0xdeadbeef), !(call) && GetLastError() == (e))
    CHK(GLE_IS(w(NULL, 8, pdf, NULL, FALSE), ERROR_INVALID_PARAMETER), "bad action gle=%lu", GetLastError());
    CHK(GLE_IS(w(NULL, 1 /* PROPERTIES */, NULL, NULL, FALSE), ERROR_INVALID_PARAMETER), "NULL name");
    CHK(GLE_IS(w(NULL, 1, L"", NULL, FALSE), ERROR_INVALID_PARAMETER), "empty name");
    CHK(GLE_IS(w(NULL, 1, (const WCHAR *)bad_ptr(), NULL, FALSE), ERROR_INVALID_PARAMETER), "unreadable name");
    CHK(GLE_IS(w(NULL, 1, L"No Such Printer 1234", NULL, FALSE), ERROR_INVALID_PRINTER_NAME), "unknown printer gle=%lu", GetLastError());
    CHK(GLE_IS(w(NULL, 2 /* NETINSTALL */, L"\\\\nosuchsrv\\nosuchprn", NULL, FALSE), ERROR_INVALID_PRINTER_NAME), "NETINSTALL unknown");
    CHK(w(NULL, 2, pdf, NULL, FALSE), "NETINSTALL gle=%lu", GetLastError());
    CHK(GLE_IS(w(NULL, 0 /* OPEN */, pdf, NULL, TRUE), ERROR_NOT_SUPPORTED), "OPEN gle=%lu", GetLastError());
    CHK(GLE_IS(w(NULL, 4 /* TESTPAGE */, pdf, NULL, TRUE), ERROR_NOT_SUPPORTED), "TESTPAGE");
    CHK(GLE_IS(w(NULL, 7 /* SERVERPROPERTIES */, NULL, NULL, TRUE), ERROR_NOT_SUPPORTED), "SERVERPROPERTIES");
    CHK(GLE_IS(a(NULL, 1, "No Such Printer 1234", NULL, FALSE), ERROR_INVALID_PRINTER_NAME), "A unknown printer");
    CHK(GLE_IS(a(NULL, 1, NULL, NULL, FALSE), ERROR_INVALID_PARAMETER), "A NULL name");
    CHK(GLE_IS(a(NULL, 1, (const char *)bad_ptr(), NULL, FALSE), ERROR_INVALID_PARAMETER), "A unreadable name");
    CHK(a(NULL, 2, "Microsoft Print to PDF", NULL, FALSE), "A NETINSTALL");
    CHK(GLE_IS(a(NULL, 0, "Microsoft Print to PDF", NULL, FALSE), ERROR_NOT_SUPPORTED), "A OPEN");
}

/* SetPrinter levels 8/9 (and PrinterProperties, the dialog PRINTACTION_PROPERTIES/DOCUMENTDEFAULTS show) change the
 * printer's default DEVMODE for every later handle; a SetPrinter without a pDevMode keeps it */
static void test_printer_defaults(void)
{
    typedef BOOL (WINAPI *open_t)(WCHAR *, HANDLE *, PRINTER_DEFAULTSW *);
    typedef BOOL (WINAPI *close_t)(HANDLE);
    typedef LONG (WINAPI *docp_t)(HWND, HANDLE, WCHAR *, DEVMODEW *, DEVMODEW *, DWORD);
    typedef BOOL (WINAPI *setp_t)(HANDLE, DWORD, BYTE *, DWORD);
    typedef BOOL (WINAPI *getp_t)(HANDLE, DWORD, BYTE *, DWORD, DWORD *);
    open_t op = (open_t)fn("winspool.drv", "OpenPrinterW");
    close_t cl = (close_t)fn("winspool.drv", "ClosePrinter");
    docp_t dp = (docp_t)fn("winspool.drv", "DocumentPropertiesW");
    setp_t sp = (setp_t)fn("winspool.drv", "SetPrinterW");
    getp_t gp = (getp_t)fn("winspool.drv", "GetPrinterW");
    CHK(op && cl && dp && sp && gp, "winspool exports");
    if (!op || !cl || !dp || !sp || !gp) return;
    WCHAR name[] = L"Microsoft Print to PDF";
    HANDLE hp = NULL;
    CHK(op(name, &hp, NULL), "OpenPrinterW gle=%lu", GetLastError());
    if (!hp) return;
    LONG size = dp(NULL, hp, name, NULL, NULL, 0);
    static BYTE b0[4096], b1[4096], b2[8192];
    DEVMODEW *orig = (DEVMODEW *)b0, *dm = (DEVMODEW *)b1;
    CHK(size > 0 && size <= (LONG)sizeof(b0) && dp(NULL, hp, name, orig, NULL, DM_OUT_BUFFER) == IDOK, "devmode size=%ld", size);
    memcpy(dm, orig, sizeof(b0));
    short flip = orig->dmOrientation == DMORIENT_LANDSCAPE ? DMORIENT_PORTRAIT : DMORIENT_LANDSCAPE;
    dm->dmOrientation = flip;
    dm->dmFields |= DM_ORIENTATION;
    PRINTER_INFO_9W i9 = { dm };
    CHK(sp(hp, 9, (BYTE *)&i9, 0), "SetPrinterW 9 gle=%lu", GetLastError());
    cl(hp);

    /* a handle opened with its own DEVMODE, then SetPrinter level 2 without one: the default stays */
    PRINTER_DEFAULTSW def = { NULL, orig, PRINTER_ACCESS_USE };
    hp = NULL;
    CHK(op(name, &hp, &def), "OpenPrinterW(defaults)");
    DWORD need = 0;
    if (hp && gp(hp, 2, b2, sizeof(b2), &need)) {
        PRINTER_INFO_2W *i2 = (PRINTER_INFO_2W *)b2;
        i2->pDevMode = NULL;
        i2->pSecurityDescriptor = NULL;
        CHK(sp(hp, 2, b2, 0), "SetPrinterW 2 gle=%lu", GetLastError());
    } else CHK(0, "GetPrinterW 2 need=%lu gle=%lu", need, GetLastError());
    if (hp) cl(hp);

    hp = NULL;
    CHK(op(name, &hp, NULL), "reopen");
    memset(b1, 0, sizeof(b1));
    CHK(hp && dp(NULL, hp, name, dm, NULL, DM_OUT_BUFFER) == IDOK && dm->dmOrientation == flip, "default kept: %d", dm->dmOrientation);
    i9.pDevMode = orig;
    CHK(hp && sp(hp, 9, (BYTE *)&i9, 0), "restore");
    if (hp) cl(hp);
}

int main(void)
{
    test_gdicomment();
    test_icm_console_handles();
    test_dwm_imm();
    test_com();
    test_wmvcore();
    test_printer_command();
    test_printer_defaults();
    if (fails) { printf("STUBBURN_GAME_CORE FAILED (%d)\n", fails); return 1; }
    printf("STUBBURN_GAME_CORE OK\n");
    return 0;
}
