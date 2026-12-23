/* Wave 1133: live Windows 11 26100 sweep91 oracle (win11_wineism_probes, ole_moniker_bind, nt_sec_tok_acl).
 *   - kernel32 atom: GlobalAddAtomExW/A reject invalid flags (only 0 and ATOM_FLAG_GLOBAL=2) with ERROR_INVALID_PARAMETER.
 *   - user32 class: RegisterClassExW with CS_GLOBALCLASS over built-in system class ("Static") fails with
 *     ERROR_CLASS_ALREADY_EXISTS; local class shadowing ("ScrollBar") succeeds and unregisters cleanly.
 *   - kernel32 DEP: GetProcessDEPPolicy(GetCurrentProcess(), NULL, NULL) faults with STATUS_ACCESS_VIOLATION.
 *   - dbghelp: UnDecorateSymbolName("?bad", ..., UNDNAME_32_BIT_DECODE) returns " ?? bad" (len 7).
 *   - user32 scrollbar: SetScrollInfo ignores cbSize==0, allows full 32-bit signed range (-10..INT_MAX), avoids
 *     signed overflow in page clamping (0..INT_MAX); GetScrollRange rejects SB_BOTH with ERROR_INVALID_PARAMETER
 *     without modifying outputs.
 *   - advapi32 CryptAPI: non-final CryptEncrypt with non-block-multiple length sets *pdwDataLen to block-aligned
 *     size on NTE_BAD_DATA; 3DES KP_KEYLEN=192; RC4 KP_PADDING=0; non-RC2 KP_EFFECTIVE_KEYLEN=NTE_BAD_KEY;
 *     RSA KP_MODE=0 & KP_PADDING=0; RSA CRYPT_OAEP decrypt failure sets *pdwDataLen=0 and ERROR_GEN_FAILURE.
 *   - ole32 monikers: FileMoniker::GetSizeMax returns 124 before Save and 108 after Save for 17-char ASCII path;
 *     FileMoniker::BindToStorage(IID_IStream) returns E_FAIL; MkParseDisplayName rejects nonexistent file paths
 *     not in ROT with MK_E_CANTOPENFILE; ClassMoniker::IsEqual(NULL)==E_INVALIDARG and BindToStorage as BindToObject;
 *     NewMoniker::IsEqual(NULL)==S_FALSE; ProgIDFromCLSID(CLSID_FileMoniker)=="file".
 *   - advapi32 security: elevated process TokenOwner is S-1-5-32-544 (BUILTIN\Administrators); FindFirstFreeAce
 *     on an 8-byte empty ACL returns base+8; SDDL AD-domain aliases ("DU","DA") fail with ERROR_INVALID_SID on
 *     a standalone machine while local aliases ("LA") succeed; AccessCheck does not map GENERIC_* bits in ACEs.
 */
#define COBJMACROS
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <objbase.h>
#include <wincrypt.h>
#include <sddl.h>
#include <setjmp.h>
#include <stdio.h>
#include <string.h>

static int g_fail;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); g_fail++; } } while (0)

static jmp_buf g_jmp;
static volatile LONG g_catch;
static volatile DWORD g_code;
static LONG CALLBACK veh(PEXCEPTION_POINTERS ep)
{
    if (!g_catch) return EXCEPTION_CONTINUE_SEARCH;
    g_catch = 0;
    g_code = ep->ExceptionRecord->ExceptionCode;
    longjmp(g_jmp, 1);
}

static void test_atom_ex(void)
{
    typedef ATOM (WINAPI *gaexw_t)(LPCWSTR, DWORD);
    typedef ATOM (WINAPI *gaexa_t)(LPCSTR, DWORD);
    HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
    gaexw_t pW = (gaexw_t)(void *)GetProcAddress(k32, "GlobalAddAtomExW");
    gaexa_t pA = (gaexa_t)(void *)GetProcAddress(k32, "GlobalAddAtomExA");
    CHECK(pW && pA);
    if (!pW || !pA) return;

    const WCHAR *nmW = L"TitaniaWave1133AtomExInvalidFlag";
    SetLastError(0);
    CHECK(pW(nmW, 1) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0);
    CHECK(GlobalFindAtomW(nmW) == 0 && GetLastError() == ERROR_FILE_NOT_FOUND);
    SetLastError(0);
    CHECK(pW(nmW, 0x80000000u) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0);
    CHECK(pA("TitaniaWave1133AtomExInvalidFlagA", 1) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);

    ATOM a = pW(nmW, 2 /* ATOM_FLAG_GLOBAL */);
    CHECK(a >= 0xC000 && GlobalFindAtomW(nmW) == a);
    if (a) GlobalDeleteAtom(a);
}

static LRESULT CALLBACK dummy_wndproc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    return DefWindowProcW(h, m, w, l);
}

static void test_builtin_global_class(void)
{
    HINSTANCE hi = GetModuleHandleW(NULL);
    WNDCLASSEXW wc;
    memset(&wc, 0, sizeof wc);
    wc.cbSize = sizeof wc;
    wc.style = CS_GLOBALCLASS;
    wc.lpfnWndProc = dummy_wndproc;
    wc.hInstance = hi;
    wc.lpszClassName = L"Static";
    SetLastError(0);
    ATOM at = RegisterClassExW(&wc);
    CHECK(at == 0 && GetLastError() == ERROR_CLASS_ALREADY_EXISTS);
    if (at) UnregisterClassW(L"Static", hi);

    /* Local class shadowing a built-in system class must still succeed */
    wc.style = 0;
    wc.lpszClassName = L"ScrollBar";
    SetLastError(0);
    at = RegisterClassExW(&wc);
    CHECK(at != 0);
    if (at) CHECK(UnregisterClassW(L"ScrollBar", hi));
}

static void test_dep_null_av(void)
{
    typedef BOOL (WINAPI *gpdp_t)(HANDLE, DWORD *, BOOL *);
    gpdp_t pGet = (gpdp_t)(void *)GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "GetProcessDEPPolicy");
    CHECK(pGet != NULL);
    if (!pGet) return;
    g_code = 0;
    if (setjmp(g_jmp) == 0) {
        g_catch = 1;
        pGet(GetCurrentProcess(), NULL, NULL);
        g_catch = 0;
    }
    CHECK(g_code == STATUS_ACCESS_VIOLATION);
}

static void test_dbghelp_undname(void)
{
    typedef DWORD (WINAPI *und_t)(const char *, char *, DWORD, DWORD);
    HMODULE md = LoadLibraryA("dbghelp.dll");
    CHECK(md != NULL);
    if (!md) return;
    und_t pUnd = (und_t)(void *)GetProcAddress(md, "UnDecorateSymbolName");
    CHECK(pUnd != NULL);
    if (pUnd) {
        char out[256];
        memset(out, 'Z', sizeof out);
        DWORD r = pUnd("?bad", out, sizeof out, 0x800 /* UNDNAME_32_BIT_DECODE */);
        CHECK(r == 7 && !strcmp(out, " ?? bad"));
        memset(out, 'Z', sizeof out);
        r = pUnd("", out, sizeof out, 0);
        CHECK(r == 4 && !strcmp(out, " ?? "));
        memset(out, 'Z', sizeof out);
        r = pUnd("?func@@YAHH@Z", out, sizeof out, 0x1000 /* UNDNAME_NAME_ONLY */);
        CHECK(r == 4 && !strcmp(out, "func"));
    }
    FreeLibrary(md);
}

static void test_scrollbar(void)
{
    HINSTANCE hi = GetModuleHandleW(NULL);
    WNDCLASSEXW wc;
    memset(&wc, 0, sizeof wc);
    wc.cbSize = sizeof wc;
    wc.lpfnWndProc = dummy_wndproc;
    wc.hInstance = hi;
    wc.lpszClassName = L"Wave1133SbWnd";
    ATOM cl = RegisterClassExW(&wc);
    CHECK(cl != 0);
    HWND w = CreateWindowExW(0, L"Wave1133SbWnd", L"sb", WS_OVERLAPPED | WS_HSCROLL | WS_VSCROLL,
                             0, 0, 200, 150, NULL, NULL, hi, NULL);
    HWND sbc = CreateWindowExW(0, L"ScrollBar", NULL, WS_CHILD | SBS_HORZ,
                               0, 0, 100, 16, w, (HMENU)(ULONG_PTR)1, hi, NULL);
    CHECK(w != NULL && sbc != NULL);
    if (!w || !sbc) {
        if (w) DestroyWindow(w);
        if (cl) UnregisterClassW(L"Wave1133SbWnd", hi);
        return;
    }

    /* 1. SetScrollInfo ignores cbSize == 0 */
    SCROLLINFO si, g;
    memset(&si, 0, sizeof si);
    si.cbSize = sizeof si;
    si.fMask = SIF_RANGE | SIF_POS;
    si.nMin = 100; si.nMax = -5; si.nPos = 1000;
    CHECK(SetScrollInfo(sbc, SB_CTL, &si, FALSE) == 100);
    si.cbSize = 0; si.fMask = 0;
    CHECK(SetScrollInfo(sbc, SB_CTL, &si, FALSE) == 100);

    /* cbSize == 0 with SIF_RANGE|SIF_POS on SB_VERT applies range 5..5 and hides WS_VSCROLL */
    si.cbSize = 0; si.fMask = SIF_RANGE | SIF_POS;
    si.nMin = 5; si.nMax = 0; si.nPos = -20;
    CHECK(SetScrollInfo(w, SB_VERT, &si, FALSE) == 5);
    memset(&g, 0, sizeof g); g.cbSize = sizeof g; g.fMask = SIF_ALL;
    CHECK(GetScrollInfo(w, SB_VERT, &g) && g.nMin == 5 && g.nMax == 5 && g.nPage == 0 && g.nPos == 5);
    CHECK((GetWindowLongW(w, GWL_STYLE) & (WS_HSCROLL | WS_VSCROLL)) == WS_HSCROLL);

    /* 2. 0..INT_MAX must not overflow page clamp */
    si.cbSize = sizeof si; si.fMask = SIF_RANGE;
    si.nMin = 0; si.nMax = 2147483647;
    CHECK(SetScrollInfo(sbc, SB_CTL, &si, FALSE) == 100);
    memset(&g, 0, sizeof g); g.cbSize = sizeof g; g.fMask = SIF_ALL;
    CHECK(GetScrollInfo(sbc, SB_CTL, &g) && g.nMin == 0 && g.nMax == 2147483647 && g.nPage == 0 && g.nPos == 100);

    /* 3. -10..INT_MAX (span > INT_MAX) accepted by SetScrollInfo */
    si.cbSize = sizeof si; si.fMask = SIF_ALL;
    si.nMin = -10; si.nMax = 2147483647; si.nPage = 10; si.nPos = 50;
    CHECK(SetScrollInfo(sbc, SB_CTL, &si, FALSE) == 50);
    memset(&g, 0, sizeof g); g.cbSize = sizeof g; g.fMask = SIF_ALL;
    CHECK(GetScrollInfo(sbc, SB_CTL, &g) && g.nMin == -10 && g.nMax == 2147483647 && g.nPage == 10 && g.nPos == 50);

    /* 3b. Full signed 32-bit range INT_MIN..INT_MAX thumb layout uses rounded 64-bit math */
    si.cbSize = sizeof si; si.fMask = SIF_ALL;
    si.nMin = (-2147483647 - 1); si.nMax = 2147483647; si.nPage = 0x80000000u; si.nPos = 0;
    CHECK(SetScrollInfo(sbc, SB_CTL, &si, FALSE) == 0);
    SCROLLBARINFO sbi;
    memset(&sbi, 0, sizeof sbi); sbi.cbSize = sizeof sbi;
    CHECK(GetScrollBarInfo(sbc, OBJID_CLIENT, &sbi) && sbi.xyThumbBottom > sbi.xyThumbTop);

    /* 4. GetScrollRange(SB_BOTH) fails with ERROR_INVALID_PARAMETER and leaves outputs untouched */
    int mn = 7, mx = 7;
    SetLastError(0);
    CHECK(!GetScrollRange(w, SB_BOTH, &mn, &mx) && GetLastError() == ERROR_INVALID_PARAMETER && mn == 7 && mx == 7);

    DestroyWindow(w);
    UnregisterClassW(L"Wave1133SbWnd", hi);
}

static void test_crypto_capi(void)
{
    HCRYPTPROV aes = 0, full = 0;
    CHECK(CryptAcquireContextW(&aes, NULL, MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_VERIFYCONTEXT));
    CHECK(CryptAcquireContextW(&full, NULL, MS_ENHANCED_PROV_W, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT));
    if (!aes || !full) {
        if (aes) CryptReleaseContext(aes, 0);
        if (full) CryptReleaseContext(full, 0);
        return;
    }

    struct { BLOBHEADER h; DWORD n; BYTE k[24]; } blob;
    HCRYPTKEY k_aes = 0, k_3des = 0, k_rc4 = 0, k_rsa = 0;
    DWORD v = 0, n = 4;

    /* AES-128: non-final non-block-multiple updates *pdwDataLen to 16; KP_EFFECTIVE_KEYLEN -> NTE_BAD_KEY */
    memset(&blob, 0, sizeof blob);
    blob.h.bType = PLAINTEXTKEYBLOB; blob.h.bVersion = CUR_BLOB_VERSION; blob.h.aiKeyAlg = CALG_AES_128;
    blob.n = 16;
    for (int i = 0; i < 16; i++) blob.k[i] = (BYTE)(i + 1);
    CHECK(CryptImportKey(aes, (const BYTE *)&blob, sizeof(BLOBHEADER) + 4 + 16, 0, CRYPT_EXPORTABLE, &k_aes));
    if (k_aes) {
        BYTE buf[32] = { 1, 2, 3, 4, 5, 6, 7, 8 };
        DWORD dlen = 8;
        SetLastError(0);
        CHECK(!CryptEncrypt(k_aes, 0, FALSE, 0, buf, &dlen, 8) && GetLastError() == (DWORD)NTE_BAD_DATA && dlen == 16);
        n = 4; SetLastError(0);
        CHECK(!CryptGetKeyParam(k_aes, KP_EFFECTIVE_KEYLEN, (BYTE *)&v, &n, 0) && GetLastError() == (DWORD)NTE_BAD_KEY);
        CryptDestroyKey(k_aes);
    }

    /* 3DES: KP_KEYLEN == 192 (0xC0); non-final len=1 -> *pdwDataLen == 8 */
    memset(&blob, 0, sizeof blob);
    blob.h.bType = PLAINTEXTKEYBLOB; blob.h.bVersion = CUR_BLOB_VERSION; blob.h.aiKeyAlg = CALG_3DES;
    blob.n = 24;
    for (int i = 0; i < 24; i++) blob.k[i] = (BYTE)(i * 7 + 1);
    CHECK(CryptImportKey(full, (const BYTE *)&blob, sizeof(BLOBHEADER) + 4 + 24, 0, 0, &k_3des));
    if (k_3des) {
        n = 4; v = 0;
        CHECK(CryptGetKeyParam(k_3des, KP_KEYLEN, (BYTE *)&v, &n, 0) && v == 192);
        BYTE buf[32] = { 'a' };
        DWORD dlen = 1;
        SetLastError(0);
        CHECK(!CryptEncrypt(k_3des, 0, FALSE, 0, buf, &dlen, 32) && GetLastError() == (DWORD)NTE_BAD_DATA && dlen == 8);
        CryptDestroyKey(k_3des);
    }

    /* RC4: KP_PADDING == 0 */
    memset(&blob, 0, sizeof blob);
    blob.h.bType = PLAINTEXTKEYBLOB; blob.h.bVersion = CUR_BLOB_VERSION; blob.h.aiKeyAlg = CALG_RC4;
    blob.n = 16;
    for (int i = 0; i < 16; i++) blob.k[i] = (BYTE)(i * 3 + 5);
    CHECK(CryptImportKey(full, (const BYTE *)&blob, sizeof(BLOBHEADER) + 4 + 16, 0, CRYPT_EXPORTABLE, &k_rc4));
    if (k_rc4) {
        n = 4; v = 99;
        CHECK(CryptGetKeyParam(k_rc4, KP_PADDING, (BYTE *)&v, &n, 0) && v == 0);
        CryptDestroyKey(k_rc4);
    }

    /* RSA: KP_MODE == 0, KP_PADDING == 0; OAEP decrypt failure -> ERROR_GEN_FAILURE & len == 0 */
    CHECK(CryptGenKey(aes, AT_KEYEXCHANGE, (512u << 16) | CRYPT_EXPORTABLE, &k_rsa));
    if (k_rsa) {
        n = 4; v = 99;
        CHECK(CryptGetKeyParam(k_rsa, KP_MODE, (BYTE *)&v, &n, 0) && v == 0);
        n = 4; v = 99;
        CHECK(CryptGetKeyParam(k_rsa, KP_PADDING, (BYTE *)&v, &n, 0) && v == 0);
        BYTE buf[64];
        memset(buf, 0x41, sizeof buf);
        DWORD dlen = 10;
        CHECK(CryptEncrypt(k_rsa, 0, TRUE, 0, buf, &dlen, sizeof buf) && dlen == 64);
        SetLastError(0);
        CHECK(!CryptDecrypt(k_rsa, 0, TRUE, CRYPT_OAEP, buf, &dlen) &&
              GetLastError() == ERROR_GEN_FAILURE && dlen == 0);
        CryptDestroyKey(k_rsa);
    }

    CryptReleaseContext(aes, 0);
    CryptReleaseContext(full, 0);
}

static void test_ole_monikers(void)
{
    CHECK(SUCCEEDED(OleInitialize(NULL)));
    IBindCtx *bc = NULL;
    CHECK(CreateBindCtx(0, &bc) == S_OK && bc);

    /* 1. FileMoniker::GetSizeMax: 124 before Save, 108 after Save; BindToStorage(IID_IStream) == E_FAIL */
    IMoniker *fm = NULL;
    CHECK(CreateFileMoniker(L"C:\\sw91nx\\a\\b.txt", &fm) == S_OK && fm);
    if (fm && bc) {
        ULARGE_INTEGER mx;
        mx.QuadPart = 0;
        CHECK(IMoniker_GetSizeMax(fm, &mx) == S_OK && mx.LowPart == 124);
        IStream *stm = NULL;
        CHECK(CreateStreamOnHGlobal(NULL, TRUE, &stm) == S_OK && stm);
        if (stm) {
            CHECK(OleSaveToStream((IPersistStream *)fm, stm) == S_OK);
            IStream_Release(stm);
        }
        mx.QuadPart = 0;
        CHECK(IMoniker_GetSizeMax(fm, &mx) == S_OK && mx.LowPart == 108);

        void *obj = (void *)1;
        CHECK(IMoniker_BindToStorage(fm, bc, NULL, &IID_IStream, &obj) == E_FAIL && obj == NULL);
        IMoniker_Release(fm);
    }

    /* 2. MkParseDisplayName rejects nonexistent file paths not in ROT (Windows 11, wave_1133:319/321) */
    if (bc) {
        ULONG eaten = 99;
        IMoniker *mk = (IMoniker *)1;
        CHECK(MkParseDisplayName(bc, L"C:\\sw91nx\\file.txt!item1!item2", &eaten, &mk) == MK_E_CANTOPENFILE && eaten == 0 && mk == NULL);
        eaten = 99; mk = (IMoniker *)1;
        CHECK(MkParseDisplayName(bc, L"..\\rel\\a.txt", &eaten, &mk) == MK_E_CANTOPENFILE && eaten == 0 && mk == NULL);

        /* Existing file still parses cleanly */
        WCHAR sysdir[MAX_PATH], k32path[MAX_PATH + 32];
        if (GetSystemDirectoryW(sysdir, MAX_PATH)) {
            swprintf(k32path, MAX_PATH + 32, L"%s\\kernel32.dll", sysdir);
            if (GetFileAttributesW(k32path) != INVALID_FILE_ATTRIBUTES) {
                eaten = 0; mk = NULL;
                CHECK(MkParseDisplayName(bc, k32path, &eaten, &mk) == S_OK && mk != NULL && eaten == (ULONG)wcslen(k32path));
                if (mk) IMoniker_Release(mk);
            }
        }
    }

    /* 3. ClassMoniker: IsEqual(NULL) == E_INVALIDARG, BindToStorage binds the class object */
    static const CLSID kGit = { 0x00000323, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
    IMoniker *cm = NULL;
    CHECK(CreateClassMoniker(&kGit, &cm) == S_OK && cm);
    if (cm && bc) {
        CHECK(IMoniker_IsEqual(cm, NULL) == E_INVALIDARG);
        void *obj = (void *)1;
        CHECK(IMoniker_BindToStorage(cm, bc, NULL, &IID_IClassFactory, &obj) == S_OK && obj && obj != (void *)1);   /* Windows 11, wave_1133:342 */
        if (obj && obj != (void *)1) IUnknown_Release((IUnknown *)obj);
        IMoniker_Release(cm);
    }

    /* 4. NewMoniker: IsEqual(NULL) == S_FALSE */
    if (bc) {
        ULONG eaten = 0;
        IMoniker *nm = NULL;
        CHECK(MkParseDisplayName(bc, L"new:00000323-0000-0000-C000-000000000046", &eaten, &nm) == S_OK && nm);
        if (nm) {
            CHECK(IMoniker_IsEqual(nm, NULL) == S_FALSE);
            IMoniker_Release(nm);
        }
    }

    /* 5. ProgIDFromCLSID(CLSID_FileMoniker) == "file" */
    static const CLSID kFileMk = { 0x00000303, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
    LPOLESTR progid = NULL;
    CHECK(ProgIDFromCLSID(&kFileMk, &progid) == S_OK && progid && !wcscmp(progid, L"file"));
    if (progid) CoTaskMemFree(progid);

    if (bc) IBindCtx_Release(bc);
    OleUninitialize();
}

static void test_security(void)
{
    /* 1. TokenOwner on elevated process token is S-1-5-32-544 (BUILTIN\Administrators) */
    HANDLE tok = NULL, imp = NULL;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &tok) && tok);
    if (tok) {
        DWORD elev = 0, rl = 0;
        if (GetTokenInformation(tok, TokenElevation, &elev, sizeof elev, &rl) && elev) {
            rl = 0;
            CHECK(!GetTokenInformation(tok, TokenOwner, NULL, 0, &rl) &&
                  GetLastError() == ERROR_INSUFFICIENT_BUFFER && rl == sizeof(void *) + 16);
            BYTE buf[64];
            CHECK(GetTokenInformation(tok, TokenOwner, buf, rl, &rl));
            LPWSTR sidstr = NULL;
            CHECK(ConvertSidToStringSidW(((TOKEN_OWNER *)buf)->Owner, &sidstr) && sidstr &&
                  !wcscmp(sidstr, L"S-1-5-32-544"));
            if (sidstr) LocalFree(sidstr);
        }

        /* 2. AccessCheck does not map GENERIC_* bits in ACE masks */
        CHECK(DuplicateTokenEx(tok, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenImpersonation, &imp) && imp);
        if (imp) {
            PSECURITY_DESCRIPTOR psd = NULL;
            CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorW(L"O:BAG:BAD:(A;;GR;;;BA)", SDDL_REVISION_1, &psd, NULL) && psd);
            if (psd) {
                GENERIC_MAPPING gm = { 0x0011, 0x0022, 0x0044, 0x1F01FF };
                BYTE psb[64];
                DWORD psl = sizeof psb, granted = 0;
                BOOL st = FALSE;
                CHECK(AccessCheck(psd, imp, MAXIMUM_ALLOWED, &gm, (PRIVILEGE_SET *)psb, &psl, &granted, &st) &&
                      st && granted == 0x80060000u);
                LocalFree(psd);
            }
            CloseHandle(imp);
        }
        CloseHandle(tok);
    }

    /* 3. FindFirstFreeAce on 8-byte empty ACL returns base + 8 */
    BYTE aclbuf[8];
    CHECK(InitializeAcl((PACL)aclbuf, sizeof aclbuf, ACL_REVISION));
    void *free_ace = NULL;
    CHECK(FindFirstFreeAce((PACL)aclbuf, &free_ace) && free_ace == aclbuf + 8);

    /* 4. SDDL AD-domain aliases ("DU", "DA") fail with ERROR_INVALID_SID on standalone machine; "LA" succeeds */
    PSECURITY_DESCRIPTOR sd = NULL;
    SetLastError(0);
    CHECK(!ConvertStringSecurityDescriptorToSecurityDescriptorW(L"O:OWG:DU", SDDL_REVISION_1, &sd, NULL) &&
          GetLastError() == ERROR_INVALID_SID && sd == NULL);
    PSID psid = NULL;
    SetLastError(0);
    CHECK(!ConvertStringSidToSidW(L"DA", &psid) && GetLastError() == ERROR_INVALID_SID && psid == NULL);
    CHECK(ConvertStringSidToSidW(L"LA", &psid) && psid != NULL);
    if (psid) LocalFree(psid);
}

int main(void)
{
    void *hveh = AddVectoredExceptionHandler(1, veh);
    test_atom_ex();
    test_builtin_global_class();
    test_dep_null_av();
    test_dbghelp_undname();
    test_scrollbar();
    test_crypto_capi();
    test_ole_monikers();
    test_security();
    if (hveh) RemoveVectoredExceptionHandler(hveh);
    if (g_fail) {
        printf("WAVE_1133 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("WAVE_1133 OK\n");
    return 0;
}
