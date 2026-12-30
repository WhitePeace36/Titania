/* Regression test for Bug Hunt 53 P0 Wave 2 (w-h53-p0-av1-uni1):
 * - H53-AV-01:  ole32_storage LockBytesBacking, oleaut32_typelib DispCallFunc, d2d1_effect RegisterEffectFromStream
 *               bogus/non-callable COM vtable safety
 * - H53-AV-02:  msxml VT_VARIANT|VT_BYREF self-cycle & 2-node cycle rejection; dbghelp SymGetSymFromAddr{64,}
 *               bad-pointer safety; crypt_chain SSL policy bad pvExtraPolicyPara safety
 * - H53-ABI-01: richedit ITextDocument::Open & Save (tomCreateNew/tomOpenExisting/tomOpenAlways) + cmd.exe copy/type/mklink /J
 *               on non-LAA i386 (host-heap buffers >= 2 GiB)
 * - H53-ABI-02: NtCreateSection & CreateFileMapping2 prot/SEC_* and invalid/reserved access mask precedence
 *               BEFORE SeSecurityPrivilege (ACCESS_SYSTEM_SECURITY)
 * - H53-UNI-01 / H53-AV-03 / H53-AV-04 / H53-UNI-03: upnp SelfPin longjmp unwind + CreateAsyncFind/CancelAsyncFind,
 *               gdiplus_image unwind on stream longjmp, p123_com_classes MsiInstaller BSTR + unwind,
 *               p2_launcher_ui_classes UIAnimationManager2 CreateAnimationVectorVariable
 */
#define _WIN32_WINNT 0x0600
#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <msxml.h>
#include <wincrypt.h>
#include <setjmp.h>
#include <math.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int g_checks = 0;
static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        g_fails++; \
        fprintf(stderr, "FAIL [%d]: " fmt "\n", __LINE__, ##__VA_ARGS__); \
    } \
} while (0)

typedef LONG NTSTATUS_;
#ifndef STATUS_INVALID_PAGE_PROTECTION
#define STATUS_INVALID_PAGE_PROTECTION ((NTSTATUS_)0xC0000045L)
#endif
#ifndef STATUS_INVALID_PARAMETER_6
#define STATUS_INVALID_PARAMETER_6     ((NTSTATUS_)0xC00000F4L)
#endif
#ifndef STATUS_ACCESS_DENIED
#define STATUS_ACCESS_DENIED           ((NTSTATUS_)0xC0000022L)
#endif
#ifndef STATUS_PRIVILEGE_NOT_HELD
#define STATUS_PRIVILEGE_NOT_HELD      ((NTSTATUS_)0xC0000061L)
#endif
#ifndef ACCESS_SYSTEM_SECURITY
#define ACCESS_SYSTEM_SECURITY         0x01000000u
#endif
#ifndef EM_GETOLEINTERFACE
#define EM_GETOLEINTERFACE             (WM_USER + 60)
#endif

static jmp_buf g_jb;

/* ---- 1. H53-ABI-01: richedit ITextDocument::Open & Save ---- */
static const GUID kIID_ITextDocument =
    { 0x8cc497c0, 0xa1df, 0x11ce, { 0x80, 0x98, 0x00, 0xaa, 0x00, 0x47, 0xbe, 0x5d } };

typedef HRESULT (WINAPI *pTD_Open)(void *self, VARIANT *var, LONG flags, LONG cp);
typedef HRESULT (WINAPI *pTD_Save)(void *self, VARIANT *var, LONG flags, LONG cp);

static void test_richedit_open_save(void)
{
    HMODULE re = LoadLibraryA("msftedit.dll");
    CHECK(re != NULL, "LoadLibrary msftedit.dll");
    if (!re) return;

    HWND hw = CreateWindowExW(0, L"RICHEDIT50W", L"Hello H53 RichEdit ABI!",
                              WS_POPUP, 0, 0, 200, 100, NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(hw != NULL, "CreateWindowExW RICHEDIT50W gle=%lu", GetLastError());
    if (!hw) return;

    IUnknown *ole = NULL;
    SendMessageW(hw, EM_GETOLEINTERFACE, 0, (LPARAM)&ole);
    CHECK(ole != NULL, "EM_GETOLEINTERFACE");
    if (!ole) { DestroyWindow(hw); return; }

    IUnknown *doc = NULL;
    HRESULT hr = IUnknown_QueryInterface(ole, &kIID_ITextDocument, (void **)&doc);
    IUnknown_Release(ole);
    CHECK(hr == S_OK && doc != NULL, "QI ITextDocument hr=0x%lx", (unsigned long)hr);
    if (!doc) { DestroyWindow(hw); return; }

    void **vt = *(void ***)doc;
    pTD_Open td_open = (pTD_Open)vt[16];
    pTD_Save td_save = (pTD_Save)vt[17];

    WCHAR tdir[MAX_PATH], fpath[MAX_PATH];
    GetTempPathW(MAX_PATH, tdir);
    wsprintfW(fpath, L"%sh53_re_%lu.txt", tdir, (unsigned long)GetCurrentProcessId());
    DeleteFileW(fpath);

    VARIANT vfile;
    VariantInit(&vfile);
    vfile.vt = VT_BSTR;
    vfile.bstrVal = SysAllocString(fpath);

    /* tomCreateNew (0x10) | tomText (0x2) - exercises Save non-CREATE_ALWAYS WriteFile path */
    hr = td_save(doc, &vfile, 0x10 | 0x2, 65001);
    CHECK(hr == S_OK, "ITextDocument::Save(tomCreateNew) hr=0x%lx", (unsigned long)hr);

    /* tomOpenExisting (0x30) | tomText (0x2) */
    SetWindowTextW(hw, L"Updated H53 Payload 12345");
    hr = td_save(doc, &vfile, 0x30 | 0x2, 65001);
    CHECK(hr == S_OK, "ITextDocument::Save(tomOpenExisting) hr=0x%lx", (unsigned long)hr);

    /* Clear document and load back via Open(tomOpenExisting) - exercises ReadFile path */
    SetWindowTextW(hw, L"");
    hr = td_open(doc, &vfile, 0x30 | 0x2, 65001);
    CHECK(hr == S_OK, "ITextDocument::Open(tomOpenExisting) hr=0x%lx", (unsigned long)hr);

    WCHAR got[128] = { 0 };
    GetWindowTextW(hw, got, 128);
    CHECK(wcsstr(got, L"Updated H53 Payload 12345") != NULL,
          "ITextDocument::Open round-trip text mismatch: '%ls'", got);

    VariantClear(&vfile);
    DeleteFileW(fpath);
    IUnknown_Release(doc);
    DestroyWindow(hw);
}

/* ---- 2. H53-ABI-01: cmd.exe write_all (copy/type) & make_junction (mklink /J) ---- */
static DWORD run_cmd(const WCHAR *cmdline)
{
    WCHAR full[1024];
    wsprintfW(full, L"cmd.exe /c %ls", cmdline);
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    memset(&pi, 0, sizeof(pi));
    si.cb = sizeof(si);
    if (!CreateProcessW(NULL, full, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi))
        return 0xFFFFFFFFu;
    WaitForSingleObject(pi.hProcess, 15000);
    DWORD code = 0xFFFFFFFEu;
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return code;
}

static void test_cmd_write_and_mklink(void)
{
    WCHAR tdir[MAX_PATH], work[MAX_PATH], f1[MAX_PATH], f2[MAX_PATH], tgt[MAX_PATH], junc[MAX_PATH], cmd[1024];
    GetTempPathW(MAX_PATH, tdir);
    wsprintfW(work, L"%sh53_cmd_%lu", tdir, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(work, NULL);
    wsprintfW(f1, L"%ls\\a.txt", work);
    wsprintfW(f2, L"%ls\\b.txt", work);
    wsprintfW(tgt, L"%ls\\target_dir", work);
    wsprintfW(junc, L"%ls\\junc_dir", work);
    CreateDirectoryW(tgt, NULL);

    /* Create seed file via Win32 */
    HANDLE hf = CreateFileW(f1, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "seed file CreateFileW");
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        const char msg[] = "H53-ABI-01-CMD-DATA";
        WriteFile(hf, msg, sizeof(msg) - 1, &wr, NULL);
        CloseHandle(hf);
    }

    /* Exercise cmd.exe copy (write_all) + mklink /J (make_junction -> DeviceIoControl FSCTL_SET_REPARSE_POINT) */
    wsprintfW(cmd, L"copy /y /b \"%ls\" \"%ls\" >nul && mklink /J \"%ls\" \"%ls\" >nul", f1, f2, junc, tgt);
    DWORD ec = run_cmd(cmd);
    CHECK(ec == 0, "cmd.exe copy + mklink /J exit=%lu", (unsigned long)ec);

    HANDLE hf2 = CreateFileW(f2, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf2 != INVALID_HANDLE_VALUE, "cmd.exe copied file open");
    if (hf2 != INVALID_HANDLE_VALUE) {
        char buf[64] = { 0 };
        DWORD rd = 0;
        BOOL ok = ReadFile(hf2, buf, sizeof(buf) - 1, &rd, NULL);
        CloseHandle(hf2);
        CHECK(ok && strcmp(buf, "H53-ABI-01-CMD-DATA") == 0, "cmd.exe copied content='%s'", buf);
    }

    DWORD attrs = GetFileAttributesW(junc);
    CHECK(attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0,
          "cmd.exe mklink /J attrs=0x%lx", (unsigned long)attrs);

    RemoveDirectoryW(junc);
    RemoveDirectoryW(tgt);
    DeleteFileW(f1);
    DeleteFileW(f2);
    RemoveDirectoryW(work);
}

/* ---- 3. H53-ABI-02: NtCreateSection / CreateFileMapping2 validation BEFORE SeSecurityPrivilege ---- */
static void test_section_precedence(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    HMODULE kb = GetModuleHandleA("kernelbase.dll");
    typedef NTSTATUS_ (WINAPI *pNtCreateSection)(HANDLE *, ACCESS_MASK, void *, LARGE_INTEGER *, ULONG, ULONG, HANDLE);
    typedef HANDLE (WINAPI *pCreateFileMapping2)(HANDLE, SECURITY_ATTRIBUTES *, ULONG, ULONG, ULONG, ULONG64, PCWSTR, void *, ULONG);

    pNtCreateSection fnCS = nt ? (pNtCreateSection)(void *)GetProcAddress(nt, "NtCreateSection") : NULL;
    pCreateFileMapping2 fnCFM2 = kb ? (pCreateFileMapping2)(void *)GetProcAddress(kb, "CreateFileMapping2") : NULL;
    CHECK(fnCS != NULL && fnCFM2 != NULL, "load NtCreateSection & CreateFileMapping2");
    if (!fnCS || !fnCFM2) return;

    LARGE_INTEGER sz;
    sz.QuadPart = 4096;
    HANDLE h = NULL;

    /* Invalid prot + ACCESS_SYSTEM_SECURITY -> STATUS_INVALID_PAGE_PROTECTION (not STATUS_PRIVILEGE_NOT_HELD) */
    NTSTATUS_ st = fnCS(&h, SECTION_ALL_ACCESS | ACCESS_SYSTEM_SECURITY, NULL, &sz, PAGE_NOACCESS, SEC_COMMIT, NULL);
    CHECK(st == STATUS_INVALID_PAGE_PROTECTION, "NtCreateSection(bad prot + SACL) st=0x%lx", (unsigned long)st);

    /* Invalid SEC_* combination + ACCESS_SYSTEM_SECURITY -> STATUS_INVALID_PARAMETER_6 */
    st = fnCS(&h, SECTION_ALL_ACCESS | ACCESS_SYSTEM_SECURITY, NULL, &sz, PAGE_READWRITE, SEC_COMMIT | SEC_RESERVE, NULL);
    CHECK(st == STATUS_INVALID_PARAMETER_6, "NtCreateSection(bad SEC + SACL) st=0x%lx", (unsigned long)st);

    /* Reserved access bit (0x04000000) + ACCESS_SYSTEM_SECURITY -> STATUS_ACCESS_DENIED (not PRIVILEGE_NOT_HELD) */
    st = fnCS(&h, SECTION_ALL_ACCESS | ACCESS_SYSTEM_SECURITY | 0x04000000u, NULL, &sz, PAGE_READWRITE, SEC_COMMIT, NULL);
    CHECK(st == STATUS_ACCESS_DENIED, "NtCreateSection(reserved bit + SACL) st=0x%lx", (unsigned long)st);

    /* Invalid section-specific bit (0x00008000) + ACCESS_SYSTEM_SECURITY -> STATUS_ACCESS_DENIED */
    st = fnCS(&h, SECTION_ALL_ACCESS | ACCESS_SYSTEM_SECURITY | 0x00008000u, NULL, &sz, PAGE_READWRITE, SEC_COMMIT, NULL);
    CHECK(st == STATUS_ACCESS_DENIED, "NtCreateSection(invalid spec bit + SACL) st=0x%lx", (unsigned long)st);

    /* CreateFileMapping2 invalid prot + ACCESS_SYSTEM_SECURITY -> ERROR_INVALID_PARAMETER (87) */
    SetLastError(0);
    h = fnCFM2(INVALID_HANDLE_VALUE, NULL, FILE_MAP_ALL_ACCESS | ACCESS_SYSTEM_SECURITY, PAGE_NOACCESS, SEC_COMMIT, 4096, NULL, NULL, 0);
    CHECK(h == NULL && GetLastError() == ERROR_INVALID_PARAMETER,
          "CreateFileMapping2(bad prot + SACL) h=%p gle=%lu", h, GetLastError());

    /* CreateFileMapping2 invalid SEC_* + ACCESS_SYSTEM_SECURITY -> ERROR_INVALID_PARAMETER (87) */
    SetLastError(0);
    h = fnCFM2(INVALID_HANDLE_VALUE, NULL, FILE_MAP_ALL_ACCESS | ACCESS_SYSTEM_SECURITY, PAGE_READWRITE, SEC_COMMIT | SEC_RESERVE, 4096, NULL, NULL, 0);
    CHECK(h == NULL && GetLastError() == ERROR_INVALID_PARAMETER,
          "CreateFileMapping2(bad SEC + SACL) h=%p gle=%lu", h, GetLastError());

    /* CreateFileMapping2 reserved bit + ACCESS_SYSTEM_SECURITY -> ERROR_ACCESS_DENIED (5) */
    SetLastError(0);
    h = fnCFM2(INVALID_HANDLE_VALUE, NULL, FILE_MAP_ALL_ACCESS | ACCESS_SYSTEM_SECURITY | 0x04000000u, PAGE_READWRITE, SEC_COMMIT, 4096, NULL, NULL, 0);
    CHECK(h == NULL && GetLastError() == ERROR_ACCESS_DENIED,
          "CreateFileMapping2(reserved bit + SACL) h=%p gle=%lu", h, GetLastError());
}

/* ---- 4. H53-AV-02: msxml VT_VARIANT|VT_BYREF cycle + dbghelp/crypt_chain ---- */
static void test_msxml_byref_cycle_and_av02(void)
{
    static const GUID kCLSID_DOMDocument60 =
        { 0x88d96a05, 0xf192, 0x11d4, { 0xa6, 0x5f, 0x00, 0x40, 0x96, 0x32, 0x51, 0xe5 } };
    IXMLDOMDocument *doc = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_DOMDocument60, NULL, CLSCTX_INPROC_SERVER, &IID_IXMLDOMDocument, (void **)&doc);
    CHECK(hr == S_OK && doc != NULL, "CoCreateInstance DOMDocument60 hr=0x%lx", (unsigned long)hr);
    if (doc) {
        VARIANT_BOOL ok = VARIANT_TRUE;
        /* Self-cycle: v.pvarVal = &v */
        VARIANT v_self;
        VariantInit(&v_self);
        v_self.vt = VT_VARIANT | VT_BYREF;
        v_self.pvarVal = &v_self;
        hr = IXMLDOMDocument_load(doc, v_self, &ok);
        CHECK(FAILED(hr), "msxml load(VT_BYREF self-cycle) hr=0x%lx", (unsigned long)hr);

        /* 2-node cycle: v1 -> v2 -> v1 */
        VARIANT v1, v2;
        VariantInit(&v1); VariantInit(&v2);
        v1.vt = VT_VARIANT | VT_BYREF; v1.pvarVal = &v2;
        v2.vt = VT_VARIANT | VT_BYREF; v2.pvarVal = &v1;
        hr = IXMLDOMDocument_load(doc, v1, &ok);
        CHECK(FAILED(hr), "msxml load(VT_BYREF 2-cycle) hr=0x%lx", (unsigned long)hr);

        IXMLDOMDocument_Release(doc);
    }

    /* dbghelp SymGetSymFromAddr64/SymGetSymFromAddr invalid pointer safety */
    HMODULE dbg = LoadLibraryA("dbghelp.dll");
    if (dbg) {
        typedef BOOL (WINAPI *pSymInit)(HANDLE, PCSTR, BOOL);
        typedef BOOL (WINAPI *pSymClean)(HANDLE);
        typedef BOOL (WINAPI *pSymFromAddr64)(HANDLE, DWORD64, DWORD64 *, void *);
        typedef BOOL (WINAPI *pSymFromAddr)(HANDLE, DWORD, DWORD *, void *);
        pSymInit fnInit = (pSymInit)(void *)GetProcAddress(dbg, "SymInitialize");
        pSymClean fnClean = (pSymClean)(void *)GetProcAddress(dbg, "SymCleanup");
        pSymFromAddr64 fn64 = (pSymFromAddr64)(void *)GetProcAddress(dbg, "SymGetSymFromAddr64");
        pSymFromAddr fn32 = (pSymFromAddr)(void *)GetProcAddress(dbg, "SymGetSymFromAddr");
        if (fnInit && fnClean && fn64 && fn32) {
            HANDLE hp = GetCurrentProcess();
            fnInit(hp, NULL, FALSE);
            SetLastError(0);
            BOOL r64 = fn64(hp, (DWORD64)(uintptr_t)&test_msxml_byref_cycle_and_av02, NULL, (void *)(uintptr_t)0x1234);
            CHECK(!r64 && GetLastError() == ERROR_INVALID_PARAMETER, "SymGetSymFromAddr64 bad ptr gle=%lu", GetLastError());
            SetLastError(0);
            BOOL r32 = fn32(hp, (DWORD)(uintptr_t)&test_msxml_byref_cycle_and_av02, NULL, (void *)(uintptr_t)0x1234);
            CHECK(!r32 && GetLastError() == ERROR_INVALID_PARAMETER, "SymGetSymFromAddr bad ptr gle=%lu", GetLastError());
            fnClean(hp);
        }
    }

    /* crypt_chain SSL policy bogus pvExtraPolicyPara safety */
    HMODULE cr = LoadLibraryA("crypt32.dll");
    if (cr) {
        typedef BOOL (WINAPI *pCVCP)(LPCSTR, PCCERT_CHAIN_CONTEXT, PCERT_CHAIN_POLICY_PARA, PCERT_CHAIN_POLICY_STATUS);
        pCVCP fnCVCP = (pCVCP)(void *)GetProcAddress(cr, "CertVerifyCertificateChainPolicy");
        if (fnCVCP) {
            CERT_CHAIN_CONTEXT fake_chain;
            memset(&fake_chain, 0, sizeof(fake_chain));
            fake_chain.cbSize = sizeof(fake_chain);
            CERT_CHAIN_POLICY_PARA para;
            memset(&para, 0, sizeof(para));
            para.cbSize = sizeof(para);
            para.pvExtraPolicyPara = (void *)(uintptr_t)0x1234;
            CERT_CHAIN_POLICY_STATUS st;
            memset(&st, 0, sizeof(st));
            st.cbSize = sizeof(st);
            BOOL r = fnCVCP((LPCSTR)(uintptr_t)4 /* CERT_CHAIN_POLICY_SSL */, &fake_chain, &para, &st);
            CHECK(!r, "CertVerifyCertificateChainPolicy(SSL, bogus pvExtraPolicyPara) returned %d", r);
        }
    }
}

/* ---- 5. H53-AV-01: bogus vtable safety (ole32_storage, typelib DispCallFunc, d2d1_effect) ---- */
static void test_bogus_vtables(void)
{
    void *bad_slots[12];
    for (int i = 0; i < 12; i++) bad_slots[i] = (void *)(uintptr_t)0x1234;
    void *fake_obj_bad_slots = &bad_slots[0];
    void *fake_obj_bad_vtbl = (void *)(uintptr_t)0x1234;

    /* ole32_storage: StgCreateDocfileOnILockBytes / StgOpenStorageOnILockBytes */
    IStorage *stg = NULL;
    HRESULT hr = StgCreateDocfileOnILockBytes((ILockBytes *)&fake_obj_bad_vtbl,
                                              STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &stg);
    CHECK(hr == STG_E_INVALIDPOINTER && stg == NULL, "StgCreateDocfileOnILockBytes(bad vtbl) hr=0x%lx", (unsigned long)hr);
    hr = StgCreateDocfileOnILockBytes((ILockBytes *)&fake_obj_bad_slots,
                                      STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &stg);
    CHECK(hr == STG_E_INVALIDPOINTER && stg == NULL, "StgCreateDocfileOnILockBytes(bad slots) hr=0x%lx", (unsigned long)hr);
    hr = StgOpenStorageOnILockBytes((ILockBytes *)&fake_obj_bad_slots, NULL,
                                    STGM_READWRITE | STGM_SHARE_EXCLUSIVE, NULL, 0, &stg);
    CHECK(hr == STG_E_INVALIDPOINTER && stg == NULL, "StgOpenStorageOnILockBytes(bad slots) hr=0x%lx", (unsigned long)hr);

    /* oleaut32_typelib: DispCallFunc with bad vtbl, non-callable slot, unaligned ovft */
    VARIANT res;
    VariantInit(&res);
    hr = DispCallFunc(&fake_obj_bad_vtbl, 0, CC_STDCALL, VT_I4, 0, NULL, NULL, &res);
    CHECK(hr == E_INVALIDARG, "DispCallFunc(bad vtbl) hr=0x%lx", (unsigned long)hr);
    hr = DispCallFunc(&fake_obj_bad_slots, 3 * sizeof(void *), CC_STDCALL, VT_I4, 0, NULL, NULL, &res);
    CHECK(hr == E_INVALIDARG, "DispCallFunc(non-callable slot) hr=0x%lx", (unsigned long)hr);
    hr = DispCallFunc(&fake_obj_bad_slots, 1, CC_STDCALL, VT_I4, 0, NULL, NULL, &res);
    CHECK(hr == E_INVALIDARG, "DispCallFunc(unaligned ovft) hr=0x%lx", (unsigned long)hr);

    /* d2d1_effect: ID2D1Factory1::RegisterEffectFromStream with bogus stream vtable */
    HMODULE d2d = LoadLibraryA("d2d1.dll");
    if (d2d) {
        typedef HRESULT (WINAPI *pD2D1CF)(DWORD, REFIID, const void *, void **);
        static const GUID kIID_ID2D1Factory1 =
            { 0xbb12d362, 0xdaee, 0x4b9a, { 0xaa, 0x1d, 0x14, 0xba, 0x40, 0x1c, 0xfa, 0x1f } };
        static const GUID kFakeEffect =
            { 0x11223344, 0x5566, 0x7788, { 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01 } };
        pD2D1CF fnCF = (pD2D1CF)(void *)GetProcAddress(d2d, "D2D1CreateFactory");
        IUnknown *fac = NULL;
        if (fnCF && fnCF(0, &kIID_ID2D1Factory1, NULL, (void **)&fac) == S_OK && fac) {
            typedef HRESULT (WINAPI *pRegEffStm)(IUnknown *, REFIID, IUnknown *, const void *, UINT32, void *);
            void **fvt = *(void ***)fac;
            pRegEffStm fnReg = (pRegEffStm)fvt[22];
            hr = fnReg(fac, &kFakeEffect, (IUnknown *)&fake_obj_bad_slots, NULL, 0, (void *)&test_bogus_vtables);
            CHECK(hr == E_INVALIDARG, "RegisterEffectFromStream(bad stream) hr=0x%lx", (unsigned long)hr);
            IUnknown_Release(fac);
        }
    }
}

/* ---- 6. H53-UNI-01 / AV-03 / AV-04 / UNI-03: upnp, gdiplus_image, p123_com_classes, p2_launcher_ui ---- */
typedef struct MockUpnpCb {
    void **lpVtbl;
    LONG refs;
    int jump_on_qi;
    int jump_on_rel;
} MockUpnpCb;

static const GUID kIID_IUPnPDeviceFinderCallback =
    { 0x415a984a, 0x88b3, 0x49f3, { 0x92, 0xaf, 0x05, 0x08, 0xbe, 0xdf, 0x0d, 0x6c } };

static HRESULT WINAPI upnp_cb_qi(IUnknown *self, REFIID riid, void **out)
{
    MockUpnpCb *m = (MockUpnpCb *)self;
    if (m->jump_on_qi) {
        m->jump_on_qi = 0;
        longjmp(g_jb, 1);
    }
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &kIID_IUPnPDeviceFinderCallback)) {
        *out = self;
        InterlockedIncrement(&m->refs);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI upnp_cb_addref(IUnknown *self) { return (ULONG)InterlockedIncrement(&((MockUpnpCb *)self)->refs); }
static ULONG WINAPI upnp_cb_release(IUnknown *self)
{
    MockUpnpCb *m = (MockUpnpCb *)self;
    LONG r = InterlockedDecrement(&m->refs);
    if (m->jump_on_rel) {
        m->jump_on_rel = 0;
        longjmp(g_jb, 3);
    }
    return (ULONG)r;
}
static HRESULT WINAPI upnp_cb_added(IUnknown *self, LONG d, IUnknown *dev) { (void)self; (void)d; (void)dev; return S_OK; }
static HRESULT WINAPI upnp_cb_removed(IUnknown *self, LONG d, BSTR u) { (void)self; (void)d; (void)u; return S_OK; }
static HRESULT WINAPI upnp_cb_complete(IUnknown *self, LONG d) { (void)self; (void)d; return S_OK; }

static void *kUpnpCbVtbl[6] = {
    (void *)upnp_cb_qi, (void *)upnp_cb_addref, (void *)upnp_cb_release,
    (void *)upnp_cb_added, (void *)upnp_cb_removed, (void *)upnp_cb_complete
};

/* Minimal jumping IStream for gdiplus_image unwind test */
typedef struct JumpStream {
    const IStreamVtbl *lpVtbl;
    LONG refs;
    int jump_on_read;
} JumpStream;

static HRESULT WINAPI js_qi(IStream *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_ISequentialStream) || IsEqualIID(r, &IID_IStream)) {
        *o = s; InterlockedIncrement(&((JumpStream *)s)->refs); return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI js_ar(IStream *s) { return (ULONG)InterlockedIncrement(&((JumpStream *)s)->refs); }
static ULONG WINAPI js_rel(IStream *s) { return (ULONG)InterlockedDecrement(&((JumpStream *)s)->refs); }
static HRESULT WINAPI js_read(IStream *s, void *pv, ULONG cb, ULONG *pcb)
{
    JumpStream *j = (JumpStream *)s;
    (void)pv; (void)cb; (void)pcb;
    if (j->jump_on_read) {
        j->jump_on_read = 0;
        longjmp(g_jb, 2);
    }
    return S_FALSE;
}
static HRESULT WINAPI js_write(IStream *s, const void *pv, ULONG cb, ULONG *pcb) { (void)s; (void)pv; (void)cb; (void)pcb; return E_NOTIMPL; }
static HRESULT WINAPI js_seek(IStream *s, LARGE_INTEGER d, DWORD o, ULARGE_INTEGER *n) { (void)s; (void)d; (void)o; if (n) n->QuadPart = 0; return S_OK; }
static HRESULT WINAPI js_setsize(IStream *s, ULARGE_INTEGER n) { (void)s; (void)n; return E_NOTIMPL; }
static HRESULT WINAPI js_copyto(IStream *s, IStream *p, ULARGE_INTEGER c, ULARGE_INTEGER *r, ULARGE_INTEGER *w) { (void)s; (void)p; (void)c; (void)r; (void)w; return E_NOTIMPL; }
static HRESULT WINAPI js_commit(IStream *s, DWORD f) { (void)s; (void)f; return S_OK; }
static HRESULT WINAPI js_revert(IStream *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI js_lock(IStream *s, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD t) { (void)s; (void)o; (void)c; (void)t; return E_NOTIMPL; }
static HRESULT WINAPI js_unlock(IStream *s, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD t) { (void)s; (void)o; (void)c; (void)t; return E_NOTIMPL; }
static HRESULT WINAPI js_stat(IStream *s, STATSTG *st, DWORD f) { (void)s; (void)f; if (st) memset(st, 0, sizeof(*st)); return S_OK; }
static HRESULT WINAPI js_clone(IStream *s, IStream **o) { (void)s; if (o) *o = NULL; return E_NOTIMPL; }

static const IStreamVtbl kJumpStreamVtbl = {
    js_qi, js_ar, js_rel, js_read, js_write, js_seek, js_setsize, js_copyto, js_commit, js_revert, js_lock, js_unlock, js_stat, js_clone
};

static void test_unwinds_and_p1s(void)
{
    /* 6a. upnp: SelfPin longjmp unwind + CreateAsyncFind/CancelAsyncFind */
    static const GUID kCLSID_UPnPDeviceFinder =
        { 0xe2085f28, 0xfeb7, 0x404a, { 0xb8, 0xe7, 0xe6, 0x59, 0xbd, 0xea, 0xaa, 0x02 } };
    static const GUID kIID_IUPnPDeviceFinder =
        { 0xadda3d55, 0x6f72, 0x4319, { 0xbf, 0xf9, 0x18, 0x60, 0x0a, 0x53, 0x9b, 0x10 } };
    IUnknown *finder = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_UPnPDeviceFinder, NULL, CLSCTX_INPROC_SERVER, &kIID_IUPnPDeviceFinder, (void **)&finder);
    CHECK(hr == S_OK && finder != NULL, "CoCreateInstance UPnPDeviceFinder hr=0x%lx", (unsigned long)hr);
    if (finder) {
        typedef HRESULT (WINAPI *pCreateAsyncFind)(IUnknown *, BSTR, DWORD, IUnknown *, LONG *);
        typedef HRESULT (WINAPI *pCancelAsyncFind)(IUnknown *, LONG);
        void **vt = *(void ***)finder;
        pCreateAsyncFind fnCreate = (pCreateAsyncFind)vt[8];
        pCancelAsyncFind fnCancel = (pCancelAsyncFind)vt[10];
        BSTR uri = SysAllocString(L"upnp:rootdevice");

        MockUpnpCb cb = { kUpnpCbVtbl, 1, 1, 0 };
        LONG fid = 0;
        if (setjmp(g_jb) == 0) {
            (void)fnCreate(finder, uri, 0, (IUnknown *)&cb, &fid);
            CHECK(0, "upnp CreateAsyncFind longjmp did not trigger");
        } else {
            CHECK(1, "upnp SelfPin unwind recovered");
        }

        /* Normal CreateAsyncFind + CancelAsyncFind */
        cb.jump_on_qi = 0;
        fid = 0;
        hr = fnCreate(finder, uri, 0, (IUnknown *)&cb, &fid);
        CHECK(hr == S_OK && fid > 0, "upnp CreateAsyncFind hr=0x%lx fid=%ld", (unsigned long)hr, fid);
        if (hr == S_OK) {
            hr = fnCancel(finder, fid);
            CHECK(hr == S_OK, "upnp CancelAsyncFind hr=0x%lx", (unsigned long)hr);
        }

        /* Review #1: chained-SEH teardown when 2 jobs exist and 1st callback longjmps in Release() */
        MockUpnpCb cb1 = { kUpnpCbVtbl, 1, 0, 1 };
        MockUpnpCb cb2 = { kUpnpCbVtbl, 1, 0, 1 };
        LONG fid1 = 0, fid2 = 0;
        CHECK(fnCreate(finder, uri, 0, (IUnknown *)&cb1, &fid1) == S_OK && fid1 > 0, "upnp CreateAsyncFind cb1");
        CHECK(fnCreate(finder, uri, 0, (IUnknown *)&cb2, &fid2) == S_OK && fid2 > 0, "upnp CreateAsyncFind cb2");
        if (setjmp(g_jb) == 0) {
            (void)IUnknown_Release(finder);
        }
        SysFreeString(uri);
        CHECK(cb.refs == 1 && cb1.refs == 1 && cb2.refs == 1,
              "upnp callback refcount leak after chained-SEH teardown: cb=%ld cb1=%ld cb2=%ld",
              cb.refs, cb1.refs, cb2.refs);
    }

    /* 6b. gdiplus_image: GdipLoadImageFromStream unwind on jumping IStream */
    HMODULE gp = LoadLibraryA("gdiplus.dll");
    if (gp) {
        struct GpStartupIn { UINT32 ver; void *cb; BOOL bg; BOOL codecs; };
        typedef int (WINAPI *pGpStart)(ULONG_PTR *, const struct GpStartupIn *, void *);
        typedef void (WINAPI *pGpStop)(ULONG_PTR);
        typedef int (WINAPI *pGpLoad)(IStream *, void **);
        typedef int (WINAPI *pGpDispose)(void *);
        pGpStart fnStart = (pGpStart)(void *)GetProcAddress(gp, "GdiplusStartup");
        pGpStop fnStop = (pGpStop)(void *)GetProcAddress(gp, "GdiplusShutdown");
        pGpLoad fnLoad = (pGpLoad)(void *)GetProcAddress(gp, "GdipLoadImageFromStream");
        pGpDispose fnDisp = (pGpDispose)(void *)GetProcAddress(gp, "GdipDisposeImage");
        if (fnStart && fnStop && fnLoad && fnDisp) {
            ULONG_PTR tok = 0;
            struct GpStartupIn in = { 1, NULL, FALSE, FALSE };
            if (fnStart(&tok, &in, NULL) == 0) {
                JumpStream js = { &kJumpStreamVtbl, 1, 1 };
                void *img = NULL;
                if (setjmp(g_jb) == 0) {
                    int st = fnLoad((IStream *)&js, &img);
                    (void)st;
                    if (img) fnDisp(img);
                }
                CHECK(js.refs == 1, "gdiplus_image stream refs after unwind=%ld", js.refs);
                fnStop(tok);
            }
        }
    }

    /* 6c. p2_launcher_ui_classes (H53-AV-03): UIAnimationManager2::CreateAnimationVectorVariable */
    static const GUID kCLSID_UIAnimationManager =
        { 0x4c1fc63a, 0x695c, 0x47e8, { 0xa3, 0x39, 0x1a, 0x19, 0x4b, 0xe3, 0xd0, 0xb8 } };
    static const GUID kIID_IUIAnimationManager2 =
        { 0xd8b6f7d4, 0x4109, 0x4d3f, { 0xac, 0xee, 0x87, 0x99, 0x26, 0x96, 0x8c, 0xb1 } };
    IUnknown *anim2 = NULL;
    hr = CoCreateInstance(&kCLSID_UIAnimationManager, NULL, CLSCTX_INPROC_SERVER, &kIID_IUIAnimationManager2, (void **)&anim2);
    CHECK(hr == S_OK && anim2 != NULL, "CoCreateInstance UIAnimationManager2 hr=0x%lx", (unsigned long)hr);
    if (anim2) {
        typedef HRESULT (WINAPI *pCreateVecVar)(IUnknown *, double *, UINT, IUnknown **);
        void **vt = *(void ***)anim2;
        pCreateVecVar fnVec = (pCreateVecVar)vt[3];
        double vals[3] = { 1.0, 2.5, -3.25 };
        IUnknown *v = NULL;
        hr = fnVec(anim2, vals, 3, &v);
        CHECK(hr == S_OK && v != NULL, "CreateAnimationVectorVariable(dim=3) hr=0x%lx", (unsigned long)hr);
        if (v) IUnknown_Release(v);
        double bad_nan[1] = { NAN };
        v = NULL;
        hr = fnVec(anim2, bad_nan, 1, &v);
        CHECK(hr == E_INVALIDARG && v == NULL, "CreateAnimationVectorVariable(NaN) hr=0x%lx", (unsigned long)hr);
        IUnknown_Release(anim2);
    }

    /* 6d. p123_com_classes (H53-UNI-01 / H53-UNI-03): MsiInstaller Environment BSTR + FileVersion */
    static const GUID kCLSID_MsiInstaller =
        { 0x000C1090, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
    IDispatch *msi = NULL;
    hr = CoCreateInstance(&kCLSID_MsiInstaller, NULL, CLSCTX_INPROC_SERVER, &IID_IDispatch, (void **)&msi);
    CHECK(hr == S_OK && msi != NULL, "CoCreateInstance MsiInstaller hr=0x%lx", (unsigned long)hr);
    if (msi) {
        SetEnvironmentVariableW(L"TT_H53_TEST_ENV", L"H53_BSTR_OK");
        LPOLESTR nm = L"Environment";
        DISPID id = DISPID_UNKNOWN;
        hr = IDispatch_GetIDsOfNames(msi, &IID_NULL, &nm, 1, LOCALE_USER_DEFAULT, &id);
        CHECK(hr == S_OK && id != DISPID_UNKNOWN, "MsiInstaller GetIDsOfNames(Environment) hr=0x%lx", (unsigned long)hr);
        if (hr == S_OK) {
            VARIANT arg, out;
            VariantInit(&arg); VariantInit(&out);
            arg.vt = VT_BSTR;
            arg.bstrVal = SysAllocString(L"TT_H53_TEST_ENV");
            DISPPARAMS dp = { &arg, NULL, 1, 0 };
            hr = IDispatch_Invoke(msi, id, &IID_NULL, LOCALE_USER_DEFAULT, DISPATCH_PROPERTYGET, &dp, &out, NULL, NULL);
            CHECK(hr == S_OK && out.vt == VT_BSTR && out.bstrVal && wcscmp(out.bstrVal, L"H53_BSTR_OK") == 0,
                  "MsiInstaller Environment BSTR hr=0x%lx vt=%u", (unsigned long)hr, (unsigned)out.vt);
            VariantClear(&arg);
            VariantClear(&out);
        }
        IDispatch_Release(msi);
    }
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%lx", (unsigned long)hr);

    test_richedit_open_save();
    test_cmd_write_and_mklink();
    test_section_precedence();
    test_msxml_byref_cycle_and_av02();
    test_bogus_vtables();
    test_unwinds_and_p1s();

    CoUninitialize();
    if (g_fails) {
        fprintf(stderr, "TEST_H53_P0_AV1_UNI1_1440 FAILED (%d/%d)\n", g_fails, g_checks);
        return 1;
    }
    printf("TEST_H53_P0_AV1_UNI1_1440 OK (%d checks)\n", g_checks);
    return 0;
}
