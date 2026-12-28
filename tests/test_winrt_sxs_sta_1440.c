/*
 * Regression test for WinRT Wave 6:
 *  - W11IMP-CM-2: SxS manifest (<activatableClass>) and registry
 *    (HKLM\SOFTWARE\Microsoft\WindowsRuntime\ActivatableClassId\<class>)
 *    WinRT out-of-builtin activation via RoGetActivationFactory / RoActivateInstance.
 *  - W11IMP-CM-3: WinRT async/event delegate STA marshaling (IAgileObject fast path
 *    vs non-agile STA dispatch across ThreadPool::RunAsync, CoreMessaging
 *    DispatcherQueue/Timer/ShutdownQueueAsync, PropertySet::MapChanged, and dead-STA safety).
 *
 * Compiled twice:
 *  - -DWINRT_TEST_DLL -> test_winrt_sxs_sta_dll_1440.dll (exports DllGetActivationFactory)
 *  - normal           -> test_winrt_sxs_sta_1440.exe
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct HSTRING__ *HSTRING;

static const GUID kIID_IUnknown          = { 0x00000000, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IInspectable      = { 0xAF86E2E0, 0xB12D, 0x4C6A, { 0x9C,0x5A,0xD7,0xAA,0x65,0x10,0x1E,0x90 } };
static const GUID kIID_IActivationFactory= { 0x00000035, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IAgileObject      = { 0x94EA2B94, 0xE9CC, 0x49E0, { 0xC0,0xFF,0xEE,0x64,0xCA,0x8F,0x5B,0x90 } };
static const GUID kIID_ITestStatics      = { 0x7A112233, 0x4455, 0x6677, { 0x88,0x99,0xAA,0xBB,0xCC,0xDD,0xEE,0x01 } };
static const GUID kIID_ITestInstance     = { 0x7A112233, 0x4455, 0x6677, { 0x88,0x99,0xAA,0xBB,0xCC,0xDD,0xEE,0x02 } };

typedef struct ITestMagic_ ITestMagic_;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(ITestMagic_ *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(ITestMagic_ *);
    ULONG   (WINAPI *Release)(ITestMagic_ *);
    HRESULT (WINAPI *GetIids)(ITestMagic_ *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(ITestMagic_ *, HSTRING *);
    HRESULT (WINAPI *GetTrustLevel)(ITestMagic_ *, int *);
    HRESULT (WINAPI *GetMagic)(ITestMagic_ *, DWORD *);
} ITestMagicVtbl_;
struct ITestMagic_ { const ITestMagicVtbl_ *lpVtbl; };

#ifdef WINRT_TEST_DLL

typedef struct ITestFactory_ ITestFactory_;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(ITestFactory_ *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(ITestFactory_ *);
    ULONG   (WINAPI *Release)(ITestFactory_ *);
    HRESULT (WINAPI *GetIids)(ITestFactory_ *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(ITestFactory_ *, HSTRING *);
    HRESULT (WINAPI *GetTrustLevel)(ITestFactory_ *, int *);
    HRESULT (WINAPI *ActivateInstance)(ITestFactory_ *, void **);
} ITestFactoryVtbl_;
struct ITestFactory_ { const ITestFactoryVtbl_ *lpVtbl; };

typedef struct {
    const ITestMagicVtbl_ *lpVtbl;
    LONG refs;
    DWORD magic;
} TestInstanceObj;

static HRESULT WINAPI inst_qi(ITestMagic_ *self, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualGUID(riid, &kIID_IUnknown) || IsEqualGUID(riid, &kIID_IInspectable) ||
        IsEqualGUID(riid, &kIID_IAgileObject) || IsEqualGUID(riid, &kIID_ITestInstance)) {
        self->lpVtbl->AddRef(self);
        *out = self;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI inst_addref(ITestMagic_ *self)
{
    TestInstanceObj *o = (TestInstanceObj *)self;
    return (ULONG)InterlockedIncrement(&o->refs);
}
static ULONG WINAPI inst_release(ITestMagic_ *self)
{
    TestInstanceObj *o = (TestInstanceObj *)self;
    LONG r = InterlockedDecrement(&o->refs);
    if (r == 0) HeapFree(GetProcessHeap(), 0, o);
    return (ULONG)r;
}
static HRESULT WINAPI inst_getiids(ITestMagic_ *self, ULONG *c, GUID **g) { (void)self; if (!c || !g) return E_POINTER; *c = 0; *g = NULL; return S_OK; }
static HRESULT WINAPI inst_getname(ITestMagic_ *self, HSTRING *n) { (void)self; if (!n) return E_POINTER; *n = NULL; return S_OK; }
static HRESULT WINAPI inst_gettrust(ITestMagic_ *self, int *t) { (void)self; if (!t) return E_POINTER; *t = 0; return S_OK; }
static HRESULT WINAPI inst_getmagic(ITestMagic_ *self, DWORD *v)
{
    TestInstanceObj *o = (TestInstanceObj *)self;
    if (!v) return E_POINTER;
    *v = o->magic;
    return S_OK;
}
static const ITestMagicVtbl_ g_inst_vtbl = {
    inst_qi, inst_addref, inst_release, inst_getiids, inst_getname, inst_gettrust, inst_getmagic
};

typedef struct TestFactoryObj TestFactoryObj;
typedef struct {
    const ITestMagicVtbl_ *lpVtbl;
    TestFactoryObj *outer;
} TestStaticsPart;

struct TestFactoryObj {
    const ITestFactoryVtbl_ *lpVtbl;
    TestStaticsPart statics;
    LONG refs;
    DWORD statics_magic;
    DWORD inst_magic;
};

static HRESULT WINAPI fac_qi(ITestFactory_ *self, REFIID riid, void **out)
{
    TestFactoryObj *o = (TestFactoryObj *)self;
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualGUID(riid, &kIID_IUnknown) || IsEqualGUID(riid, &kIID_IInspectable) ||
        IsEqualGUID(riid, &kIID_IActivationFactory) || IsEqualGUID(riid, &kIID_IAgileObject)) {
        InterlockedIncrement(&o->refs);
        *out = self;
        return S_OK;
    }
    if (IsEqualGUID(riid, &kIID_ITestStatics)) {
        InterlockedIncrement(&o->refs);
        *out = &o->statics;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI fac_addref(ITestFactory_ *self)
{
    TestFactoryObj *o = (TestFactoryObj *)self;
    return (ULONG)InterlockedIncrement(&o->refs);
}
static ULONG WINAPI fac_release(ITestFactory_ *self)
{
    TestFactoryObj *o = (TestFactoryObj *)self;
    LONG r = InterlockedDecrement(&o->refs);
    if (r == 0) HeapFree(GetProcessHeap(), 0, o);
    return (ULONG)r;
}
static HRESULT WINAPI fac_getiids(ITestFactory_ *self, ULONG *c, GUID **g) { (void)self; if (!c || !g) return E_POINTER; *c = 0; *g = NULL; return S_OK; }
static HRESULT WINAPI fac_getname(ITestFactory_ *self, HSTRING *n) { (void)self; if (!n) return E_POINTER; *n = NULL; return (HRESULT)0x8000000E; }
static HRESULT WINAPI fac_gettrust(ITestFactory_ *self, int *t) { (void)self; if (!t) return E_POINTER; *t = 0; return S_OK; }
static HRESULT WINAPI fac_activate(ITestFactory_ *self, void **out)
{
    TestFactoryObj *o = (TestFactoryObj *)self;
    if (!out) return E_POINTER;
    *out = NULL;
    TestInstanceObj *inst = (TestInstanceObj *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*inst));
    if (!inst) return E_OUTOFMEMORY;
    inst->lpVtbl = &g_inst_vtbl;
    inst->refs = 1;
    inst->magic = o->inst_magic;
    *out = inst;
    return S_OK;
}
static const ITestFactoryVtbl_ g_fac_vtbl = {
    fac_qi, fac_addref, fac_release, fac_getiids, fac_getname, fac_gettrust, fac_activate
};

static HRESULT WINAPI stat_qi(ITestMagic_ *self, REFIID riid, void **out)
{
    TestStaticsPart *p = (TestStaticsPart *)self;
    return fac_qi((ITestFactory_ *)p->outer, riid, out);
}
static ULONG WINAPI stat_addref(ITestMagic_ *self) { return fac_addref((ITestFactory_ *)((TestStaticsPart *)self)->outer); }
static ULONG WINAPI stat_release(ITestMagic_ *self) { return fac_release((ITestFactory_ *)((TestStaticsPart *)self)->outer); }
static HRESULT WINAPI stat_getiids(ITestMagic_ *self, ULONG *c, GUID **g) { return fac_getiids((ITestFactory_ *)((TestStaticsPart *)self)->outer, c, g); }
static HRESULT WINAPI stat_getname(ITestMagic_ *self, HSTRING *n) { return fac_getname((ITestFactory_ *)((TestStaticsPart *)self)->outer, n); }
static HRESULT WINAPI stat_gettrust(ITestMagic_ *self, int *t) { return fac_gettrust((ITestFactory_ *)((TestStaticsPart *)self)->outer, t); }
static HRESULT WINAPI stat_getmagic(ITestMagic_ *self, DWORD *v)
{
    TestStaticsPart *p = (TestStaticsPart *)self;
    if (!v) return E_POINTER;
    *v = p->outer->statics_magic;
    return S_OK;
}
static const ITestMagicVtbl_ g_stat_vtbl = {
    stat_qi, stat_addref, stat_release, stat_getiids, stat_getname, stat_gettrust, stat_getmagic
};

typedef const WCHAR *(WINAPI *fn_WindowsGetStringRawBuffer)(HSTRING, UINT32 *);

__declspec(dllexport) HRESULT WINAPI DllGetActivationFactory(HSTRING cls, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    HMODULE hcb = GetModuleHandleW(L"combase.dll");
    if (!hcb) hcb = LoadLibraryW(L"combase.dll");
    fn_WindowsGetStringRawBuffer pRaw = hcb ? (fn_WindowsGetStringRawBuffer)GetProcAddress(hcb, "WindowsGetStringRawBuffer") : NULL;
    if (!pRaw) return E_FAIL;
    UINT32 len = 0;
    const WCHAR *name = pRaw(cls, &len);
    if (!name || !len) return E_INVALIDARG;

    DWORD sm = 0, im = 0;
    if (wcscmp(name, L"TitaniaTest.SxsComponent") == 0) {
        sm = 0x53585331u;
        im = 0x53585349u;
    } else if (wcscmp(name, L"TitaniaTest.RegComponent") == 0) {
        sm = 0x52454731u;
        im = 0x52454749u;
    } else {
        return (HRESULT)0x80040111; /* CLASS_E_CLASSNOTAVAILABLE */
    }
    TestFactoryObj *f = (TestFactoryObj *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*f));
    if (!f) return E_OUTOFMEMORY;
    f->lpVtbl = &g_fac_vtbl;
    f->statics.lpVtbl = &g_stat_vtbl;
    f->statics.outer = f;
    f->refs = 1;
    f->statics_magic = sm;
    f->inst_magic = im;
    *out = f;
    return S_OK;
}

BOOL WINAPI DllMain(HINSTANCE inst, DWORD reason, void *reserved)
{
    (void)inst; (void)reason; (void)reserved;
    return TRUE;
}

#else /* !WINRT_TEST_DLL */

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

typedef HRESULT (WINAPI *fn_RoInitialize)(int);
typedef void    (WINAPI *fn_RoUninitialize)(void);
typedef HRESULT (WINAPI *fn_WindowsCreateString)(const WCHAR *, UINT32, HSTRING *);
typedef HRESULT (WINAPI *fn_WindowsDeleteString)(HSTRING);
typedef HRESULT (WINAPI *fn_RoGetActivationFactory)(HSTRING, REFIID, void **);
typedef HRESULT (WINAPI *fn_RoActivateInstance)(HSTRING, void **);

static fn_RoInitialize          pRoInitialize;
static fn_RoUninitialize        pRoUninitialize;
static fn_WindowsCreateString   pWinCreateStr;
static fn_WindowsDeleteString   pWinDeleteStr;
static fn_RoGetActivationFactory pRoGetAF;
static fn_RoActivateInstance    pRoActivate;

static HSTRING make_hstr(const WCHAR *s)
{
    HSTRING h = NULL;
    pWinCreateStr(s, (UINT32)wcslen(s), &h);
    return h;
}

static void pump_until_event(HANDLE ev, DWORD timeout_ms)
{
    DWORD start = GetTickCount();
    for (;;) {
        MSG msg;
        while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        if (WaitForSingleObject(ev, 0) == WAIT_OBJECT_0) return;
        DWORD elapsed = GetTickCount() - start;
        if (elapsed >= timeout_ms) return;
        DWORD rem = timeout_ms - elapsed;
        DWORD r = MsgWaitForMultipleObjects(1, &ev, FALSE, rem, QS_ALLINPUT);
        if (r == WAIT_OBJECT_0 || r == WAIT_TIMEOUT || r == WAIT_FAILED) {
            while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
            return;
        }
    }
}

/* ============================================================================
 * Part 1: W11IMP-CM-2 (SxS manifest + Registry WinRT Activation)
 * ============================================================================ */
static void test_w11imp_cm2_sxs_and_registry(void)
{
    HSTRING hSxs = make_hstr(L"TitaniaTest.SxsComponent");
    HSTRING hReg = make_hstr(L"TitaniaTest.RegComponent");
    HSTRING hOop = make_hstr(L"TitaniaTest.OopComponent");
    HSTRING hBad = make_hstr(L"..\\TitaniaTest.RegComponent");
    HSTRING hMiss = make_hstr(L"TitaniaTest.MissingDllComponent");

    void *tmp = NULL;
    HRESULT hr = pRoGetAF(hSxs, &kIID_IActivationFactory, &tmp);
    CHECK(hr == (HRESULT)0x80040154 && tmp == NULL, "unregistered SxsComponent hr=0x%lx", (unsigned long)hr);

    /* Locate companion DLL built next to this test exe */
    WCHAR exe_path[MAX_PATH];
    DWORD n = GetModuleFileNameW(NULL, exe_path, MAX_PATH);
    CHECK(n > 0 && n < MAX_PATH, "GetModuleFileNameW");
    WCHAR *slash = wcsrchr(exe_path, L'\\');
    if (slash) slash[1] = 0;

    WCHAR src_dll[MAX_PATH];
    swprintf(src_dll, MAX_PATH, L"%ls%ls", exe_path, L"test_winrt_sxs_sta_dll_1440.dll");
    CHECK(GetFileAttributesW(src_dll) != INVALID_FILE_ATTRIBUTES, "companion dll exists: %ls", src_dll);

    /* Create isolated temp dir with a copy of the DLL + an SxS manifest */
    WCHAR tmp_root[MAX_PATH], dir[MAX_PATH], dst_dll[MAX_PATH], man_path[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_root);
    swprintf(dir, MAX_PATH, L"%lswinrt_sxs_1440_%lu", tmp_root, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(dir, NULL);
    swprintf(dst_dll, MAX_PATH, L"%ls\\test_winrt_sxs_sta_dll_1440.dll", dir);
    swprintf(man_path, MAX_PATH, L"%ls\\test_sxs.manifest", dir);
    CHECK(CopyFileW(src_dll, dst_dll, FALSE), "CopyFileW companion dll");

    static const char kManifest[] =
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\r\n"
        "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">\r\n"
        "  <assemblyIdentity name=\"TitaniaTest.WinRtSxs\" version=\"1.0.0.0\" type=\"win32\"/>\r\n"
        "  <file name=\"test_winrt_sxs_sta_dll_1440.dll\">\r\n"
        "    <activatableClass name=\"TitaniaTest.SxsComponent\" threadingModel=\"both\" xmlns=\"urn:schemas-microsoft-com:winrt.v1\"/>\r\n"
        "  </file>\r\n"
        "</assembly>\r\n";
    HANDLE hf = CreateFileW(man_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "create manifest file");
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(hf, kManifest, (DWORD)(sizeof(kManifest) - 1), &wr, NULL);
        CloseHandle(hf);
    }

    ACTCTXW ac = { 0 };
    ac.cbSize = sizeof(ac);
    ac.dwFlags = ACTCTX_FLAG_ASSEMBLY_DIRECTORY_VALID;
    ac.lpSource = man_path;
    ac.lpAssemblyDirectory = dir;
    HANDLE hctx = CreateActCtxW(&ac);
    CHECK(hctx != INVALID_HANDLE_VALUE, "CreateActCtxW gle=%lu", (unsigned long)GetLastError());

    ULONG_PTR cookie = 0;
    BOOL activated = (hctx != INVALID_HANDLE_VALUE) && ActivateActCtx(hctx, &cookie);
    CHECK(activated, "ActivateActCtx gle=%lu", (unsigned long)GetLastError());
    if (activated) {
        ITestMagic_ *stat = NULL;
        hr = pRoGetAF(hSxs, &kIID_ITestStatics, (void **)&stat);
        CHECK(hr == S_OK && stat != NULL, "SxS RoGetActivationFactory hr=0x%lx", (unsigned long)hr);
        if (stat) {
            DWORD m = 0;
            CHECK(stat->lpVtbl->GetMagic(stat, &m) == S_OK && m == 0x53585331u, "SxS statics magic=0x%lx", (unsigned long)m);
            stat->lpVtbl->Release(stat);
        }

        IUnknown *inst_u = NULL;
        hr = pRoActivate(hSxs, (void **)&inst_u);
        CHECK(hr == S_OK && inst_u != NULL, "SxS RoActivateInstance hr=0x%lx", (unsigned long)hr);
        if (inst_u) {
            ITestMagic_ *im = NULL;
            hr = inst_u->lpVtbl->QueryInterface(inst_u, &kIID_ITestInstance, (void **)&im);
            CHECK(hr == S_OK && im != NULL, "SxS instance QI hr=0x%lx", (unsigned long)hr);
            if (im) {
                DWORD m = 0;
                CHECK(im->lpVtbl->GetMagic(im, &m) == S_OK && m == 0x53585349u, "SxS instance magic=0x%lx", (unsigned long)m);
                im->lpVtbl->Release(im);
            }
            inst_u->lpVtbl->Release(inst_u);
        }

        /* Embedded NUL in HSTRING must NOT match SxS class name */
        static const WCHAR nul_cls[] = L"TitaniaTest.SxsComponent\0Extra";
        HSTRING hNul = NULL;
        pWinCreateStr(nul_cls, (UINT32)(sizeof(nul_cls) / sizeof(nul_cls[0]) - 1), &hNul);
        tmp = NULL;
        hr = pRoGetAF(hNul, &kIID_IActivationFactory, &tmp);
        CHECK(hr == (HRESULT)0x80040154 && tmp == NULL, "SxS embedded NUL rejected hr=0x%lx", (unsigned long)hr);
        pWinDeleteStr(hNul);

        DeactivateActCtx(0, cookie);
    }
    if (hctx != INVALID_HANDLE_VALUE) ReleaseActCtx(hctx);

    /* After deactivating actctx, SxsComponent must be REGDB_E_CLASSNOTREG again */
    tmp = NULL;
    hr = pRoGetAF(hSxs, &kIID_IActivationFactory, &tmp);
    CHECK(hr == (HRESULT)0x80040154 && tmp == NULL, "post-deactivate SxsComponent hr=0x%lx", (unsigned long)hr);

    /* Registry activation with REG_EXPAND_SZ DllPath + ActivationType=0 */
    SetEnvironmentVariableW(L"TITANIA_WINRT_TEST_DLL", dst_dll);
    HKEY hk_reg = NULL, hk_oop = NULL, hk_miss = NULL;
    LONG rc = RegCreateKeyExW(HKEY_LOCAL_MACHINE,
                              L"SOFTWARE\\Microsoft\\WindowsRuntime\\ActivatableClassId\\TitaniaTest.RegComponent",
                              0, NULL, 0, KEY_WRITE, NULL, &hk_reg, NULL);
    CHECK(rc == ERROR_SUCCESS, "RegCreateKeyExW RegComponent rc=%ld", (long)rc);
    if (rc == ERROR_SUCCESS) {
        const WCHAR *exp_val = L"%TITANIA_WINRT_TEST_DLL%";
        DWORD act_type = 0;
        RegSetValueExW(hk_reg, L"DllPath", 0, REG_EXPAND_SZ, (const BYTE *)exp_val, (DWORD)((wcslen(exp_val) + 1) * sizeof(WCHAR)));
        RegSetValueExW(hk_reg, L"ActivationType", 0, REG_DWORD, (const BYTE *)&act_type, sizeof(act_type));
        RegCloseKey(hk_reg);

        ITestMagic_ *stat = NULL;
        hr = pRoGetAF(hReg, &kIID_ITestStatics, (void **)&stat);
        CHECK(hr == S_OK && stat != NULL, "Reg RoGetActivationFactory hr=0x%lx", (unsigned long)hr);
        if (stat) {
            DWORD m = 0;
            CHECK(stat->lpVtbl->GetMagic(stat, &m) == S_OK && m == 0x52454731u, "Reg statics magic=0x%lx", (unsigned long)m);
            stat->lpVtbl->Release(stat);
        }

        IUnknown *inst_u = NULL;
        hr = pRoActivate(hReg, (void **)&inst_u);
        CHECK(hr == S_OK && inst_u != NULL, "Reg RoActivateInstance hr=0x%lx", (unsigned long)hr);
        if (inst_u) {
            ITestMagic_ *im = NULL;
            hr = inst_u->lpVtbl->QueryInterface(inst_u, &kIID_ITestInstance, (void **)&im);
            CHECK(hr == S_OK && im != NULL, "Reg instance QI hr=0x%lx", (unsigned long)hr);
            if (im) {
                DWORD m = 0;
                CHECK(im->lpVtbl->GetMagic(im, &m) == S_OK && m == 0x52454749u, "Reg instance magic=0x%lx", (unsigned long)m);
                im->lpVtbl->Release(im);
            }
            inst_u->lpVtbl->Release(inst_u);
        }
    }

    /* Path traversal rejected */
    tmp = NULL;
    hr = pRoGetAF(hBad, &kIID_IActivationFactory, &tmp);
    CHECK(hr == (HRESULT)0x80040154 && tmp == NULL, "traversal class rejected hr=0x%lx", (unsigned long)hr);

    /* ActivationType = 1 (OutOfProcess) rejected cleanly */
    if (RegCreateKeyExW(HKEY_LOCAL_MACHINE,
                        L"SOFTWARE\\Microsoft\\WindowsRuntime\\ActivatableClassId\\TitaniaTest.OopComponent",
                        0, NULL, 0, KEY_WRITE, NULL, &hk_oop, NULL) == ERROR_SUCCESS) {
        DWORD act_type = 1;
        RegSetValueExW(hk_oop, L"DllPath", 0, REG_SZ, (const BYTE *)dst_dll, (DWORD)((wcslen(dst_dll) + 1) * sizeof(WCHAR)));
        RegSetValueExW(hk_oop, L"ActivationType", 0, REG_DWORD, (const BYTE *)&act_type, sizeof(act_type));
        RegCloseKey(hk_oop);
        tmp = NULL;
        hr = pRoGetAF(hOop, &kIID_IActivationFactory, &tmp);
        CHECK(hr == (HRESULT)0x80040154 && tmp == NULL, "OutOfProcess rejected hr=0x%lx", (unsigned long)hr);
    }

    /* Missing DLL path returns HRESULT_FROM_WIN32(ERROR_MOD_NOT_FOUND) */
    if (RegCreateKeyExW(HKEY_LOCAL_MACHINE,
                        L"SOFTWARE\\Microsoft\\WindowsRuntime\\ActivatableClassId\\TitaniaTest.MissingDllComponent",
                        0, NULL, 0, KEY_WRITE, NULL, &hk_miss, NULL) == ERROR_SUCCESS) {
        const WCHAR *missing = L"C:\\no_such_dir_1440\\missing_winrt_1440.dll";
        RegSetValueExW(hk_miss, L"DllPath", 0, REG_SZ, (const BYTE *)missing, (DWORD)((wcslen(missing) + 1) * sizeof(WCHAR)));
        RegCloseKey(hk_miss);
        tmp = NULL;
        hr = pRoGetAF(hMiss, &kIID_IActivationFactory, &tmp);
        CHECK(hr == (HRESULT)0x8007007E && tmp == NULL, "missing DllPath hr=0x%lx", (unsigned long)hr);
    }

    /* Cleanup registry & temp files (note DLL may stay loaded so delete manifest & keys) */
    RegDeleteKeyW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\WindowsRuntime\\ActivatableClassId\\TitaniaTest.RegComponent");
    RegDeleteKeyW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\WindowsRuntime\\ActivatableClassId\\TitaniaTest.OopComponent");
    RegDeleteKeyW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\WindowsRuntime\\ActivatableClassId\\TitaniaTest.MissingDllComponent");
    SetEnvironmentVariableW(L"TITANIA_WINRT_TEST_DLL", NULL);
    DeleteFileW(man_path);
    DeleteFileW(dst_dll);
    RemoveDirectoryW(dir);

    pWinDeleteStr(hSxs);
    pWinDeleteStr(hReg);
    pWinDeleteStr(hOop);
    pWinDeleteStr(hBad);
    pWinDeleteStr(hMiss);
}

/* ============================================================================
 * Part 2: W11IMP-CM-3 (WinRT Delegate STA Marshaling vs IAgileObject Fast Path)
 * ============================================================================ */

static const GUID kIID_IThreadPoolStatics = { 0xB6BF67DD, 0x84BD, 0x44F8, { 0xAC,0x1C,0x93,0xEB,0xCB,0x9D,0xBA,0x91 } };
static const GUID kIID_IAsyncAction       = { 0x5A648006, 0x843A, 0x4DA9, { 0x86,0x5B,0x9D,0x26,0xE5,0xDF,0xAD,0x7B } };
static const GUID kIID_IObservableMap_PS  = { 0x236AAC9D, 0xFB12, 0x5C4D, { 0xA4,0x1C,0x9E,0x44,0x5F,0xB4,0xD7,0xEC } };
static const GUID kIID_IMap_PS            = { 0x1B0D3570, 0x0877, 0x5EC2, { 0x8A,0x2C,0x3B,0x95,0x39,0x50,0x6A,0xCA } };

typedef struct { int64_t value; } EventTok_;

typedef struct IAsyncAction_T IAsyncAction_T;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IAsyncAction_T *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IAsyncAction_T *);
    ULONG   (WINAPI *Release)(IAsyncAction_T *);
    HRESULT (WINAPI *GetIids)(IAsyncAction_T *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(IAsyncAction_T *, HSTRING *);
    HRESULT (WINAPI *GetTrustLevel)(IAsyncAction_T *, int *);
    HRESULT (WINAPI *put_Completed)(IAsyncAction_T *, void *);
    HRESULT (WINAPI *get_Completed)(IAsyncAction_T *, void **);
    HRESULT (WINAPI *GetResults)(IAsyncAction_T *);
} IAsyncActionVtbl_T;
struct IAsyncAction_T { const IAsyncActionVtbl_T *lpVtbl; };

typedef struct IThreadPoolStatics_T IThreadPoolStatics_T;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IThreadPoolStatics_T *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IThreadPoolStatics_T *);
    ULONG   (WINAPI *Release)(IThreadPoolStatics_T *);
    HRESULT (WINAPI *GetIids)(IThreadPoolStatics_T *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(IThreadPoolStatics_T *, HSTRING *);
    HRESULT (WINAPI *GetTrustLevel)(IThreadPoolStatics_T *, int *);
    HRESULT (WINAPI *RunAsync)(IThreadPoolStatics_T *, void *, IAsyncAction_T **);
} IThreadPoolStaticsVtbl_T;
struct IThreadPoolStatics_T { const IThreadPoolStaticsVtbl_T *lpVtbl; };

/* CoreMessaging interfaces */
typedef struct { DWORD dwSize; int32_t threadType; int32_t apartmentType; } DQOpts_;
typedef struct { int64_t Duration; } TimeSpan_;

typedef struct IDQTimer_T IDQTimer_T;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IDQTimer_T *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IDQTimer_T *);
    ULONG   (WINAPI *Release)(IDQTimer_T *);
    HRESULT (WINAPI *GetIids)(IDQTimer_T *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(IDQTimer_T *, HSTRING *);
    HRESULT (WINAPI *GetTrustLevel)(IDQTimer_T *, int *);
    HRESULT (WINAPI *get_Interval)(IDQTimer_T *, TimeSpan_ *);
    HRESULT (WINAPI *put_Interval)(IDQTimer_T *, TimeSpan_);
    HRESULT (WINAPI *get_IsRunning)(IDQTimer_T *, BYTE *);
    HRESULT (WINAPI *get_IsRepeating)(IDQTimer_T *, BYTE *);
    HRESULT (WINAPI *put_IsRepeating)(IDQTimer_T *, BYTE);
    HRESULT (WINAPI *Start)(IDQTimer_T *);
    HRESULT (WINAPI *Stop)(IDQTimer_T *);
    HRESULT (WINAPI *add_Tick)(IDQTimer_T *, void *, EventTok_ *);
    HRESULT (WINAPI *remove_Tick)(IDQTimer_T *, EventTok_);
} IDQTimerVtbl_T;
struct IDQTimer_T { const IDQTimerVtbl_T *lpVtbl; };

typedef struct IDQ_T IDQ_T;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IDQ_T *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IDQ_T *);
    ULONG   (WINAPI *Release)(IDQ_T *);
    HRESULT (WINAPI *GetIids)(IDQ_T *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(IDQ_T *, HSTRING *);
    HRESULT (WINAPI *GetTrustLevel)(IDQ_T *, int *);
    HRESULT (WINAPI *CreateTimer)(IDQ_T *, IDQTimer_T **);
    HRESULT (WINAPI *TryEnqueue)(IDQ_T *, void *, BYTE *);
    HRESULT (WINAPI *TryEnqueueWithPriority)(IDQ_T *, int32_t, void *, BYTE *);
    HRESULT (WINAPI *add_ShutdownStarting)(IDQ_T *, void *, EventTok_ *);
    HRESULT (WINAPI *remove_ShutdownStarting)(IDQ_T *, EventTok_);
    HRESULT (WINAPI *add_ShutdownCompleted)(IDQ_T *, void *, EventTok_ *);
    HRESULT (WINAPI *remove_ShutdownCompleted)(IDQ_T *, EventTok_);
} IDQVtbl_T;
struct IDQ_T { const IDQVtbl_T *lpVtbl; };

typedef struct IDQCtrl_T IDQCtrl_T;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IDQCtrl_T *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IDQCtrl_T *);
    ULONG   (WINAPI *Release)(IDQCtrl_T *);
    HRESULT (WINAPI *GetIids)(IDQCtrl_T *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(IDQCtrl_T *, HSTRING *);
    HRESULT (WINAPI *GetTrustLevel)(IDQCtrl_T *, int *);
    HRESULT (WINAPI *get_DispatcherQueue)(IDQCtrl_T *, IDQ_T **);
    HRESULT (WINAPI *ShutdownQueueAsync)(IDQCtrl_T *, IAsyncAction_T **);
} IDQCtrlVtbl_T;
struct IDQCtrl_T { const IDQCtrlVtbl_T *lpVtbl; };

/* PropertySet IMap + IObservableMap */
typedef struct IMapPS_T IMapPS_T;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IMapPS_T *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IMapPS_T *);
    ULONG   (WINAPI *Release)(IMapPS_T *);
    HRESULT (WINAPI *GetIids)(IMapPS_T *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(IMapPS_T *, HSTRING *);
    HRESULT (WINAPI *GetTrustLevel)(IMapPS_T *, int *);
    HRESULT (WINAPI *Lookup)(IMapPS_T *, HSTRING, void **);
    HRESULT (WINAPI *get_Size)(IMapPS_T *, UINT32 *);
    HRESULT (WINAPI *HasKey)(IMapPS_T *, HSTRING, BYTE *);
    HRESULT (WINAPI *GetView)(IMapPS_T *, void **);
    HRESULT (WINAPI *Insert)(IMapPS_T *, HSTRING, void *, BYTE *);
    HRESULT (WINAPI *Remove)(IMapPS_T *, HSTRING);
    HRESULT (WINAPI *Clear)(IMapPS_T *);
} IMapPSVtbl_T;
struct IMapPS_T { const IMapPSVtbl_T *lpVtbl; };

typedef struct IObsMapPS_T IObsMapPS_T;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IObsMapPS_T *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IObsMapPS_T *);
    ULONG   (WINAPI *Release)(IObsMapPS_T *);
    HRESULT (WINAPI *GetIids)(IObsMapPS_T *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(IObsMapPS_T *, HSTRING *);
    HRESULT (WINAPI *GetTrustLevel)(IObsMapPS_T *, int *);
    HRESULT (WINAPI *add_MapChanged)(IObsMapPS_T *, void *, EventTok_ *);
    HRESULT (WINAPI *remove_MapChanged)(IObsMapPS_T *, EventTok_);
} IObsMapPSVtbl_T;
struct IObsMapPS_T { const IObsMapPSVtbl_T *lpVtbl; };

/* WorkItemHandler for ThreadPool::RunAsync */
typedef struct WorkItemObj WorkItemObj;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(WorkItemObj *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(WorkItemObj *);
    ULONG   (WINAPI *Release)(WorkItemObj *);
    HRESULT (WINAPI *Invoke)(WorkItemObj *, void *);
} WorkItemVtbl;
struct WorkItemObj {
    const WorkItemVtbl *lpVtbl;
    LONG refs;
    HANDLE gate;
    volatile DWORD run_tid;
};
static HRESULT WINAPI wi_qi(WorkItemObj *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    *o = NULL;
    if (IsEqualGUID(r, &kIID_IUnknown) || IsEqualGUID(r, &kIID_IAgileObject)) {
        InterlockedIncrement(&s->refs); *o = s; return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI wi_ar(WorkItemObj *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI wi_rel(WorkItemObj *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI wi_invoke(WorkItemObj *s, void *op)
{
    (void)op;
    s->run_tid = GetCurrentThreadId();
    if (s->gate) WaitForSingleObject(s->gate, 3000);
    return S_OK;
}
static const WorkItemVtbl g_wi_vtbl = { wi_qi, wi_ar, wi_rel, wi_invoke };

/* Generic 2-arg WinRT delegate (matches both AsyncCompletedHandler(info, status) and TypedEventHandler(sender, args)) */
typedef struct TestDelegate TestDelegate;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(TestDelegate *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(TestDelegate *);
    ULONG   (WINAPI *Release)(TestDelegate *);
    HRESULT (WINAPI *Invoke)(TestDelegate *, void *, void *);
} TestDelegateVtbl;
struct TestDelegate {
    const TestDelegateVtbl *lpVtbl;
    LONG refs;
    int agile;
    volatile LONG agile_qi_count;
    volatile LONG calls;
    volatile DWORD invoke_tid;
    HANDLE ev;
};
static HRESULT WINAPI td_qi(TestDelegate *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    *o = NULL;
    if (IsEqualGUID(r, &kIID_IUnknown)) {
        InterlockedIncrement(&s->refs); *o = s; return S_OK;
    }
    if (IsEqualGUID(r, &kIID_IAgileObject)) {
        InterlockedIncrement(&s->agile_qi_count);
        if (s->agile) { InterlockedIncrement(&s->refs); *o = s; return S_OK; }
        return E_NOINTERFACE;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI td_ar(TestDelegate *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI td_rel(TestDelegate *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI td_invoke(TestDelegate *s, void *a, void *b)
{
    (void)a; (void)b;
    s->invoke_tid = GetCurrentThreadId();
    InterlockedIncrement(&s->calls);
    if (s->ev) SetEvent(s->ev);
    return S_OK;
}
static const TestDelegateVtbl g_td_vtbl = { td_qi, td_ar, td_rel, td_invoke };

/* Simple 0-arg IDispatcherQueueHandler to record dedicated queue thread id */
typedef struct DqProbeHandler DqProbeHandler;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(DqProbeHandler *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(DqProbeHandler *);
    ULONG   (WINAPI *Release)(DqProbeHandler *);
    HRESULT (WINAPI *Invoke)(DqProbeHandler *);
} DqProbeVtbl;
struct DqProbeHandler {
    const DqProbeVtbl *lpVtbl;
    LONG refs;
    volatile DWORD tid;
    HANDLE ev;
};
static HRESULT WINAPI dqp_qi(DqProbeHandler *s, REFIID r, void **o)
{
    if (!o) return E_POINTER; *o = NULL;
    if (IsEqualGUID(r, &kIID_IUnknown) || IsEqualGUID(r, &kIID_IAgileObject)) {
        InterlockedIncrement(&s->refs); *o = s; return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI dqp_ar(DqProbeHandler *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI dqp_rel(DqProbeHandler *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI dqp_inv(DqProbeHandler *s) { s->tid = GetCurrentThreadId(); SetEvent(s->ev); return S_OK; }
static const DqProbeVtbl g_dqp_vtbl = { dqp_qi, dqp_ar, dqp_rel, dqp_inv };

typedef struct {
    IMapPS_T *map;
    volatile DWORD tid;
} MapInsertArg;

static DWORD WINAPI map_insert_worker(void *param)
{
    MapInsertArg *a = (MapInsertArg *)param;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    a->tid = GetCurrentThreadId();
    HSTRING k = make_hstr(L"cross_thread_key");
    BYTE replaced = 0;
    a->map->lpVtbl->Insert(a->map, k, NULL, &replaced);
    pWinDeleteStr(k);
    CoUninitialize();
    return 0;
}

typedef struct {
    IMapPS_T *map;
    TestDelegate *del;
    HANDLE ready;
} DeadStaArg;

static DWORD WINAPI dead_sta_thread(void *param)
{
    DeadStaArg *a = (DeadStaArg *)param;
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    IObsMapPS_T *obs = NULL;
    if (a->map->lpVtbl->QueryInterface(a->map, &kIID_IObservableMap_PS, (void **)&obs) == S_OK && obs) {
        EventTok_ tok = { 0 };
        obs->lpVtbl->add_MapChanged(obs, a->del, &tok);
        obs->lpVtbl->Release(obs);
    }
    CoUninitialize();
    SetEvent(a->ready);
    return 0;
}

static DWORD WINAPI sta_marshal_test_thread(void *param)
{
    (void)param;
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(hr == S_OK, "STA CoInitializeEx hr=0x%lx", (unsigned long)hr);
    DWORD sta_tid = GetCurrentThreadId();

    /* ---- 2A: ThreadPool::RunAsync CompletedAsyncAction: non-agile STA vs agile fast path ---- */
    HSTRING hTp = make_hstr(L"Windows.System.Threading.ThreadPool");
    IThreadPoolStatics_T *tp = NULL;
    hr = pRoGetAF(hTp, &kIID_IThreadPoolStatics, (void **)&tp);
    CHECK(hr == S_OK && tp != NULL, "ThreadPool statics hr=0x%lx", (unsigned long)hr);
    pWinDeleteStr(hTp);

    if (tp) {
        /* 2A.1: Non-agile STA handler -> must run on sta_tid! */
        HANDLE gate = CreateEventW(NULL, TRUE, FALSE, NULL);
        HANDLE done = CreateEventW(NULL, TRUE, FALSE, NULL);
        WorkItemObj wi = { &g_wi_vtbl, 1, gate, 0 };
        TestDelegate non_agile = { &g_td_vtbl, 1, 0, 0, 0, 0, done };
        IAsyncAction_T *act = NULL;
        hr = tp->lpVtbl->RunAsync(tp, &wi, &act);
        CHECK(hr == S_OK && act != NULL, "RunAsync non-agile hr=0x%lx", (unsigned long)hr);
        if (act) {
            hr = act->lpVtbl->put_Completed(act, &non_agile);
            CHECK(hr == S_OK, "put_Completed non-agile hr=0x%lx", (unsigned long)hr);
            SetEvent(gate);
            pump_until_event(done, 3000);
            CHECK(wi.run_tid != 0 && wi.run_tid != sta_tid, "WorkItem ran on worker tid=%lu (sta=%lu)", (unsigned long)wi.run_tid, (unsigned long)sta_tid);
            CHECK(non_agile.agile_qi_count >= 1, "IAgileObject QI queried (%ld)", (long)non_agile.agile_qi_count);
            CHECK(non_agile.calls == 1, "non-agile Completed invoked (%ld)", (long)non_agile.calls);
            CHECK(non_agile.invoke_tid == sta_tid, "non-agile Completed marshaled to STA tid=%lu (got=%lu)", (unsigned long)sta_tid, (unsigned long)non_agile.invoke_tid);
            act->lpVtbl->Release(act);
        }
        CloseHandle(gate);
        CloseHandle(done);

        /* 2A.2: Agile handler -> runs directly on worker thread without STA message pump! */
        gate = CreateEventW(NULL, TRUE, FALSE, NULL);
        done = CreateEventW(NULL, TRUE, FALSE, NULL);
        WorkItemObj wi2 = { &g_wi_vtbl, 1, gate, 0 };
        TestDelegate agile = { &g_td_vtbl, 1, 1, 0, 0, 0, done };
        act = NULL;
        hr = tp->lpVtbl->RunAsync(tp, &wi2, &act);
        CHECK(hr == S_OK && act != NULL, "RunAsync agile hr=0x%lx", (unsigned long)hr);
        if (act) {
            hr = act->lpVtbl->put_Completed(act, &agile);
            CHECK(hr == S_OK, "put_Completed agile hr=0x%lx", (unsigned long)hr);
            SetEvent(gate);
            DWORD wr = WaitForSingleObject(done, 3000);
            CHECK(wr == WAIT_OBJECT_0, "agile Completed fired without STA pump wr=%lu", (unsigned long)wr);
            CHECK(agile.agile_qi_count >= 1, "agile IAgileObject QI queried (%ld)", (long)agile.agile_qi_count);
            CHECK(agile.calls == 1, "agile Completed invoked (%ld)", (long)agile.calls);
            CHECK(agile.invoke_tid == wi2.run_tid && agile.invoke_tid != sta_tid,
                  "agile Completed fast-path on worker tid=%lu (work=%lu sta=%lu)",
                  (unsigned long)agile.invoke_tid, (unsigned long)wi2.run_tid, (unsigned long)sta_tid);
            act->lpVtbl->Release(act);
        }
        CloseHandle(gate);
        CloseHandle(done);
        tp->lpVtbl->Release(tp);
    }

    /* ---- 2B: CoreMessaging dedicated DispatcherQueue: Timer::Tick + ShutdownStarting/Completed + ShutdownQueueAsync ---- */
    HMODULE hcm = LoadLibraryW(L"coremessaging.dll");
    typedef HRESULT (WINAPI *fn_CreateDQC)(DQOpts_, IDQCtrl_T **);
    fn_CreateDQC pCreateDQC = hcm ? (fn_CreateDQC)GetProcAddress(hcm, "CreateDispatcherQueueController") : NULL;
    CHECK(pCreateDQC != NULL, "CreateDispatcherQueueController loaded");
    if (pCreateDQC) {
        DQOpts_ opts = { sizeof(opts), 1 /* DEDICATED */, 2 /* STA */ };
        IDQCtrl_T *ctrl = NULL;
        hr = pCreateDQC(opts, &ctrl);
        CHECK(hr == S_OK && ctrl != NULL, "CreateDispatcherQueueController hr=0x%lx", (unsigned long)hr);
        if (ctrl) {
            IDQ_T *dq = NULL;
            hr = ctrl->lpVtbl->get_DispatcherQueue(ctrl, &dq);
            CHECK(hr == S_OK && dq != NULL, "get_DispatcherQueue hr=0x%lx", (unsigned long)hr);
            if (dq) {
                /* Discover dedicated queue thread id */
                HANDLE probe_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
                DqProbeHandler probe = { &g_dqp_vtbl, 1, 0, probe_ev };
                BYTE enq = 0;
                CHECK(dq->lpVtbl->TryEnqueue(dq, &probe, &enq) == S_OK && enq == 1, "TryEnqueue probe");
                WaitForSingleObject(probe_ev, 3000);
                CloseHandle(probe_ev);
                DWORD dq_tid = probe.tid;
                CHECK(dq_tid != 0 && dq_tid != sta_tid, "dedicated DQ thread tid=%lu != sta=%lu", (unsigned long)dq_tid, (unsigned long)sta_tid);

                /* Timer::Tick non-agile STA handler */
                IDQTimer_T *tmr = NULL;
                hr = dq->lpVtbl->CreateTimer(dq, &tmr);
                CHECK(hr == S_OK && tmr != NULL, "CreateTimer hr=0x%lx", (unsigned long)hr);
                if (tmr) {
                    HANDLE tick_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
                    TestDelegate tick_del = { &g_td_vtbl, 1, 0, 0, 0, 0, tick_ev };
                    EventTok_ ttok = { 0 };
                    TimeSpan_ ts = { 200000 }; /* 20ms */
                    tmr->lpVtbl->put_IsRepeating(tmr, 0);
                    tmr->lpVtbl->put_Interval(tmr, ts);
                    CHECK(tmr->lpVtbl->add_Tick(tmr, &tick_del, &ttok) == S_OK, "add_Tick");
                    CHECK(tmr->lpVtbl->Start(tmr) == S_OK, "Timer::Start");
                    pump_until_event(tick_ev, 3000);
                    CHECK(tick_del.calls == 1 && tick_del.invoke_tid == sta_tid,
                          "Timer::Tick marshaled to STA calls=%ld tid=%lu (sta=%lu dq=%lu)",
                          (long)tick_del.calls, (unsigned long)tick_del.invoke_tid, (unsigned long)sta_tid, (unsigned long)dq_tid);
                    tmr->lpVtbl->remove_Tick(tmr, ttok);
                    tmr->lpVtbl->Release(tmr);
                    CloseHandle(tick_ev);
                }

                /* ShutdownStarting + ShutdownCompleted + ShutdownQueueAsync non-agile STA handlers */
                HANDLE ss_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
                HANDLE sc_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
                HANDLE sa_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
                TestDelegate ss_del = { &g_td_vtbl, 1, 0, 0, 0, 0, ss_ev };
                TestDelegate sc_del = { &g_td_vtbl, 1, 0, 0, 0, 0, sc_ev };
                TestDelegate sa_del = { &g_td_vtbl, 1, 0, 0, 0, 0, sa_ev };
                EventTok_ t1 = { 0 }, t2 = { 0 };
                CHECK(dq->lpVtbl->add_ShutdownStarting(dq, &ss_del, &t1) == S_OK, "add_ShutdownStarting");
                CHECK(dq->lpVtbl->add_ShutdownCompleted(dq, &sc_del, &t2) == S_OK, "add_ShutdownCompleted");

                IAsyncAction_T *sd_act = NULL;
                hr = ctrl->lpVtbl->ShutdownQueueAsync(ctrl, &sd_act);
                CHECK(hr == S_OK && sd_act != NULL, "ShutdownQueueAsync hr=0x%lx", (unsigned long)hr);
                if (sd_act) {
                    CHECK(sd_act->lpVtbl->put_Completed(sd_act, &sa_del) == S_OK, "ShutdownQueueAsync put_Completed");
                    pump_until_event(sa_ev, 3000);
                    pump_until_event(sc_ev, 1000);
                    pump_until_event(ss_ev, 1000);
                    CHECK(ss_del.calls == 1 && ss_del.invoke_tid == sta_tid,
                          "ShutdownStarting marshaled to STA calls=%ld tid=%lu (sta=%lu)", (long)ss_del.calls, (unsigned long)ss_del.invoke_tid, (unsigned long)sta_tid);
                    CHECK(sc_del.calls == 1 && sc_del.invoke_tid == sta_tid,
                          "ShutdownCompleted marshaled to STA calls=%ld tid=%lu (sta=%lu)", (long)sc_del.calls, (unsigned long)sc_del.invoke_tid, (unsigned long)sta_tid);
                    CHECK(sa_del.calls == 1 && sa_del.invoke_tid == sta_tid,
                          "ShutdownQueueAsync Completed marshaled to STA calls=%ld tid=%lu (sta=%lu)", (long)sa_del.calls, (unsigned long)sa_del.invoke_tid, (unsigned long)sta_tid);
                    sd_act->lpVtbl->Release(sd_act);
                }
                CloseHandle(ss_ev);
                CloseHandle(sc_ev);
                CloseHandle(sa_ev);
                dq->lpVtbl->Release(dq);
            }
            ctrl->lpVtbl->Release(ctrl);
        }
    }

    /* ---- 2C: PropertySet cross-thread MapChanged: agile runs on writer thread, non-agile marshals to STA ---- */
    HSTRING hPs = make_hstr(L"Windows.Foundation.Collections.PropertySet");
    IUnknown *ps_u = NULL;
    hr = pRoActivate(hPs, (void **)&ps_u);
    pWinDeleteStr(hPs);
    CHECK(hr == S_OK && ps_u != NULL, "Activate PropertySet hr=0x%lx", (unsigned long)hr);
    if (ps_u) {
        IMapPS_T *map = NULL;
        IObsMapPS_T *obs = NULL;
        CHECK(ps_u->lpVtbl->QueryInterface(ps_u, &kIID_IMap_PS, (void **)&map) == S_OK && map, "QI IMap");
        CHECK(ps_u->lpVtbl->QueryInterface(ps_u, &kIID_IObservableMap_PS, (void **)&obs) == S_OK && obs, "QI IObservableMap");
        if (map && obs) {
            HANDLE ev_na = CreateEventW(NULL, TRUE, FALSE, NULL);
            TestDelegate mc_na = { &g_td_vtbl, 1, 0, 0, 0, 0, ev_na };
            TestDelegate mc_ag = { &g_td_vtbl, 1, 1, 0, 0, 0, NULL };
            EventTok_ tna = { 0 }, tag = { 0 };
            CHECK(obs->lpVtbl->add_MapChanged(obs, &mc_na, &tna) == S_OK, "add_MapChanged non-agile");
            CHECK(obs->lpVtbl->add_MapChanged(obs, &mc_ag, &tag) == S_OK, "add_MapChanged agile");

            MapInsertArg ma = { map, 0 };
            HANDLE wt = CreateThread(NULL, 0, map_insert_worker, &ma, 0, NULL);
            CHECK(wt != NULL, "spawn map_insert_worker");
            if (wt) {
                WaitForSingleObject(wt, 3000);
                CloseHandle(wt);
            }
            /* Agile handler must already have run on writer thread; non-agile waits for STA pump */
            CHECK(mc_ag.calls == 1 && mc_ag.invoke_tid == ma.tid && mc_ag.invoke_tid != sta_tid,
                  "MapChanged agile fast path calls=%ld tid=%lu (writer=%lu sta=%lu)",
                  (long)mc_ag.calls, (unsigned long)mc_ag.invoke_tid, (unsigned long)ma.tid, (unsigned long)sta_tid);
            CHECK(mc_na.calls == 0, "MapChanged non-agile deferred until STA pump (calls=%ld)", (long)mc_na.calls);
            pump_until_event(ev_na, 3000);
            CHECK(mc_na.calls == 1 && mc_na.invoke_tid == sta_tid,
                  "MapChanged non-agile marshaled to STA calls=%ld tid=%lu (sta=%lu)",
                  (long)mc_na.calls, (unsigned long)mc_na.invoke_tid, (unsigned long)sta_tid);

            obs->lpVtbl->remove_MapChanged(obs, tna);
            obs->lpVtbl->remove_MapChanged(obs, tag);
            CloseHandle(ev_na);

            /* ---- 2D: Dead STA safety: delegate registered on exited STA must NOT be invoked on wrong thread ---- */
            HANDLE dead_ready = CreateEventW(NULL, TRUE, FALSE, NULL);
            TestDelegate dead_del = { &g_td_vtbl, 1, 0, 0, 0, 0, NULL };
            DeadStaArg da = { map, &dead_del, dead_ready };
            HANDLE dt = CreateThread(NULL, 0, dead_sta_thread, &da, 0, NULL);
            CHECK(dt != NULL, "spawn dead_sta_thread");
            if (dt) {
                WaitForSingleObject(dt, 3000);
                CloseHandle(dt);
            }
            CloseHandle(dead_ready);
            HSTRING dk = make_hstr(L"dead_sta_key");
            BYTE rep = 0;
            map->lpVtbl->Insert(map, dk, NULL, &rep);
            pWinDeleteStr(dk);
            CHECK(dead_del.calls == 0, "dead STA delegate not invoked on wrong thread (calls=%ld)", (long)dead_del.calls);
        }
        if (obs) obs->lpVtbl->Release(obs);
        if (map) map->lpVtbl->Release(map);
        ps_u->lpVtbl->Release(ps_u);
    }

    CoUninitialize();
    return 0;
}

int main(void)
{
    HMODULE hcb = LoadLibraryW(L"combase.dll");
    CHECK(hcb != NULL, "LoadLibraryW(combase.dll)");
    pRoInitialize  = (fn_RoInitialize)GetProcAddress(hcb, "RoInitialize");
    pRoUninitialize = (fn_RoUninitialize)GetProcAddress(hcb, "RoUninitialize");
    pWinCreateStr  = (fn_WindowsCreateString)GetProcAddress(hcb, "WindowsCreateString");
    pWinDeleteStr  = (fn_WindowsDeleteString)GetProcAddress(hcb, "WindowsDeleteString");
    pRoGetAF       = (fn_RoGetActivationFactory)GetProcAddress(hcb, "RoGetActivationFactory");
    pRoActivate    = (fn_RoActivateInstance)GetProcAddress(hcb, "RoActivateInstance");
    CHECK(pRoInitialize && pRoUninitialize && pWinCreateStr && pWinDeleteStr && pRoGetAF && pRoActivate, "resolve combase APIs");

    CHECK(pRoInitialize(1 /* RO_INIT_MULTITHREADED */) == S_OK, "RoInitialize(MTA)");

    test_w11imp_cm2_sxs_and_registry();

    HANDLE th = CreateThread(NULL, 0, sta_marshal_test_thread, NULL, 0, NULL);
    CHECK(th != NULL, "CreateThread(sta_marshal_test_thread)");
    if (th) {
        DWORD wr = WaitForSingleObject(th, 10000);
        CHECK(wr == WAIT_OBJECT_0, "sta_marshal_test_thread finished wr=%lu", (unsigned long)wr);
        CloseHandle(th);
    }

    pRoUninitialize();
    if (g_fails == 0) {
        printf("TEST_WINRT_SXS_STA_1440 OK\n");
        return 0;
    }
    fprintf(stderr, "TEST_WINRT_SXS_STA_1440 FAILED (%d failures)\n", g_fails);
    return 1;
}

#endif /* WINRT_TEST_DLL */
