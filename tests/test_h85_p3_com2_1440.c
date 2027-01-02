/* Regression test for Hunt 85 Wave 0 (H84-AV-12 Part 2):
 * Fault-safe COM publish (AddRef + tt_poke rollback, initial *out = nullptr via tt_poke)
 * in src/p2_launcher_ui_classes.cpp and src/p2_web_script_classes.cpp on x64 & i386:
 *   - QueryInterface (primary + tear-off IIDs) with NULL / RO / NOACCESS *out -> E_POINTER, 0 ref leak
 *   - Factories (CoCreateInstance / DllGetClassObject / CreateAnimationVariable / CreateStoryboard /
 *     GetFolderByName / _NewEnum / Clone / get_SpecialFolders / get_Environment / CreateShortcut /
 *     Execute / ParseDisplayName) with NULL / RO / NOACCESS *out -> E_POINTER, 0 ref leak
 *   - Getters (get_Application / get_Parent / get_Error / get_Modules / Reduce / CommonPrefixWith)
 *     with NULL / RO / NOACCESS *out -> E_POINTER, 0 ref leak
 *   - Concurrent PAGE_READWRITE <-> PAGE_READONLY flip race on *out -> zero AV/crash, 0 ref leak
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

static int g_fail;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

static const GUID kCLSID_UIAnimationManager =
    { 0x4c1fc63a, 0x695c, 0x47e8, { 0xa3, 0x39, 0x1a, 0x19, 0x4b, 0xe3, 0xd0, 0xb8 } };
static const GUID kIID_IUIAnimationManager =
    { 0x9169896c, 0xac8d, 0x4e7d, { 0x94, 0xe5, 0x67, 0xfa, 0x4d, 0xc2, 0xf2, 0xe8 } };
static const GUID kIID_IUIAnimationManager2 =
    { 0xd8b6f7d4, 0x4109, 0x4d3f, { 0xac, 0xee, 0x87, 0x99, 0x26, 0x96, 0x8c, 0xb1 } };

static const GUID kCLSID_Shell =
    { 0x13709620, 0xc279, 0x11ce, { 0xa4, 0x9e, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00 } };
static const GUID kIID_IShellDispatch =
    { 0xd8f015c0, 0xc278, 0x11ce, { 0xa4, 0x9e, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00 } };

static const GUID kCLSID_KnownFolderManager =
    { 0x4df0c730, 0xdf9d, 0x4ae3, { 0x91, 0x53, 0xaa, 0x6b, 0x82, 0xe9, 0x79, 0x5a } };
static const GUID kIID_IKnownFolderManager =
    { 0x8be2d872, 0x86aa, 0x4d47, { 0xb7, 0x76, 0x32, 0xcc, 0xa4, 0x0c, 0x70, 0x18 } };

static const GUID kCLSID_ShellBrowserWindow =
    { 0xc08afd90, 0xf2a1, 0x11d1, { 0x84, 0x55, 0x00, 0xa0, 0xc9, 0x1f, 0x38, 0x80 } };
static const GUID kIID_IWebBrowser2 =
    { 0xd30c1661, 0xcdaf, 0x11d0, { 0x8a, 0x3e, 0x00, 0xc0, 0x4f, 0xc9, 0xe2, 0x6e } };

static const GUID kCLSID_Dictionary =
    { 0xEE09B103, 0x97E0, 0x11CF, { 0x97, 0x8F, 0x00, 0xA0, 0x24, 0x63, 0xE0, 0x6F } };
static const GUID kIID_IDictionary =
    { 0x42C642C1, 0x97E1, 0x11CF, { 0x97, 0x8F, 0x00, 0xA0, 0x24, 0x63, 0xE0, 0x6F } };
static const GUID kIID_IProvideClassInfo =
    { 0xB196B283, 0xBAB4, 0x101A, { 0xB6, 0x9C, 0x00, 0xAA, 0x00, 0x34, 0x1D, 0x07 } };

static const GUID kCLSID_WshShell =
    { 0x72C24DD5, 0xD70A, 0x438B, { 0x8A, 0x42, 0x98, 0x42, 0x4B, 0x88, 0xAF, 0xB8 } };
static const GUID kIID_IWshShell3 =
    { 0x41904400, 0xBE18, 0x11D3, { 0xA2, 0x8B, 0x00, 0x10, 0x4B, 0xD3, 0x50, 0x90 } };

/* Minimal IActiveScriptSite for VBScript SetScriptSite so GetScriptDispatch succeeds */
static HRESULT WINAPI min_site_qi(void *self, const GUID *iid, void **out)
{
    static const GUID kIID_IActiveScriptSite =
        { 0xDB01A1E3, 0xA42B, 0x11CF, { 0x8F, 0x20, 0x00, 0x80, 0x5F, 0x2C, 0xD0, 0x64 } };
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &kIID_IActiveScriptSite)) {
        *out = self;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI min_site_addref(void *self) { (void)self; return 2; }
static ULONG WINAPI min_site_release(void *self) { (void)self; return 1; }
static HRESULT WINAPI min_site_get_lcid(void *self, LCID *p) { (void)self; if (p) *p = 0x0409; return S_OK; }
static HRESULT WINAPI min_site_get_item(void *self, const WCHAR *n, DWORD m, IUnknown **u, ITypeInfo **t)
{ (void)self; (void)n; (void)m; if (u) *u = NULL; if (t) *t = NULL; return E_NOTIMPL; }
static HRESULT WINAPI min_site_get_doc(void *self, BSTR *p) { (void)self; if (p) *p = NULL; return E_NOTIMPL; }
static HRESULT WINAPI min_site_on_term(void *self, const VARIANT *v, const EXCEPINFO *e) { (void)self; (void)v; (void)e; return S_OK; }
static HRESULT WINAPI min_site_on_state(void *self, LONG s) { (void)self; (void)s; return S_OK; }
static HRESULT WINAPI min_site_on_err(void *self, IUnknown *e) { (void)self; (void)e; return S_OK; }
static HRESULT WINAPI min_site_on_enter(void *self) { (void)self; return S_OK; }
static HRESULT WINAPI min_site_on_leave(void *self) { (void)self; return S_OK; }
static void *g_min_site_vtbl[11] = {
    (void *)min_site_qi, (void *)min_site_addref, (void *)min_site_release,
    (void *)min_site_get_lcid, (void *)min_site_get_item, (void *)min_site_get_doc,
    (void *)min_site_on_term, (void *)min_site_on_state, (void *)min_site_on_err,
    (void *)min_site_on_enter, (void *)min_site_on_leave
};
static struct { void **vtbl; } g_min_site = { g_min_site_vtbl };

static const GUID kCLSID_VBScript =
    { 0xB54F3741, 0x5B07, 0x11CF, { 0xA4, 0xB0, 0x00, 0xAA, 0x00, 0x4A, 0x55, 0xE8 } };
static const GUID kIID_IActiveScript =
    { 0xBB1A2AE1, 0xA4F9, 0x11CF, { 0x8F, 0x20, 0x00, 0x80, 0x5F, 0x2C, 0xD0, 0x64 } };
#ifdef _WIN64
static const GUID kIID_IActiveScriptParse =
    { 0xC7EF7658, 0xE1EE, 0x480E, { 0x97, 0xEA, 0xD5, 0x2C, 0xB4, 0xD7, 0x6D, 0x17 } };
#else
static const GUID kIID_IActiveScriptParse =
    { 0xBB1A2AE2, 0xA4F9, 0x11CF, { 0x8F, 0x20, 0x00, 0x80, 0x5F, 0x2C, 0xD0, 0x64 } };
#endif

static const GUID kCLSID_VBScriptRegExp =
    { 0x3F4DACA4, 0x160D, 0x11D2, { 0xA8, 0xE9, 0x00, 0x10, 0x4B, 0x36, 0x5C, 0x9F } };
static const GUID kIID_IRegExp2 =
    { 0x3F4DACB0, 0x160D, 0x11D2, { 0xA8, 0xE9, 0x00, 0x10, 0x4B, 0x36, 0x5C, 0x9F } };

static const GUID kCLSID_ScriptControl =
    { 0x0E59F1D5, 0x1FBE, 0x11D0, { 0x8F, 0xF2, 0x00, 0xA0, 0xD1, 0x00, 0x38, 0xBC } };
static const GUID kIID_IScriptControl =
    { 0x0E59F1D3, 0x1FBE, 0x11D0, { 0x8F, 0xF2, 0x00, 0xA0, 0xD1, 0x00, 0x38, 0xBC } };

static const GUID kCLSID_MSITStore =
    { 0x9D148290, 0xB9C8, 0x11D0, { 0xA4, 0xCC, 0x00, 0x00, 0xF8, 0x01, 0x49, 0xF6 } };
static const GUID kIID_IParseDisplayName =
    { 0x0000011A, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };

static ULONG get_refcount(IUnknown *u)
{
    u->lpVtbl->AddRef(u);
    return u->lpVtbl->Release(u);
}

static void **alloc_ro_slot(void)
{
    void **p = (void **)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!p) return NULL;
    *p = (void *)(uintptr_t)0xDEADBEEFu;
    DWORD oldp = 0;
    if (!VirtualProtect(p, 4096, PAGE_READONLY, &oldp)) {
        VirtualFree(p, 0, MEM_RELEASE);
        return NULL;
    }
    return p;
}

static void **alloc_noaccess_slot(void)
{
    return (void **)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
}

static void test_qi_faults(const char *tag, IUnknown *obj, const GUID *iid, void **ro_out, void **na_out)
{
    ULONG r0 = get_refcount(obj);
    HRESULT hr_null = obj->lpVtbl->QueryInterface(obj, iid, NULL);
    HRESULT hr_ro   = obj->lpVtbl->QueryInterface(obj, iid, ro_out);
    HRESULT hr_na   = obj->lpVtbl->QueryInterface(obj, iid, na_out);
    ULONG r1 = get_refcount(obj);
    CHECK(hr_null == E_POINTER, "%s QI(NULL) hr=0x%08lx", tag, (unsigned long)hr_null);
    CHECK(hr_ro   == E_POINTER, "%s QI(RO) hr=0x%08lx", tag, (unsigned long)hr_ro);
    CHECK(hr_na   == E_POINTER, "%s QI(NOACCESS) hr=0x%08lx", tag, (unsigned long)hr_na);
    CHECK(*ro_out == (void *)(uintptr_t)0xDEADBEEFu, "%s QI(RO) clobbered RO slot", tag);
    CHECK(r1 == r0, "%s QI refcount leak: before=%lu after=%lu", tag, (unsigned long)r0, (unsigned long)r1);
}

struct FlipCtx {
    void **slot;
    volatile LONG stop;
};

static DWORD WINAPI flipper_thread(LPVOID arg)
{
    struct FlipCtx *ctx = (struct FlipCtx *)arg;
    DWORD oldp = 0;
    while (!InterlockedCompareExchange(&ctx->stop, 0, 0)) {
        VirtualProtect(ctx->slot, 4096, PAGE_READONLY, &oldp);
        VirtualProtect(ctx->slot, 4096, PAGE_READWRITE, &oldp);
    }
    VirtualProtect(ctx->slot, 4096, PAGE_READWRITE, &oldp);
    return 0;
}

static void test_qi_race(const char *tag, IUnknown *obj, const GUID *iid)
{
    void **slot = (void **)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(slot != NULL, "%s race alloc", tag);
    if (!slot) return;
    struct FlipCtx ctx;
    ctx.slot = slot;
    ctx.stop = 0;
    HANDLE th = CreateThread(NULL, 0, flipper_thread, &ctx, 0, NULL);
    CHECK(th != NULL, "%s race thread", tag);
    ULONG r0 = get_refcount(obj);
    int ok_cnt = 0, ep_cnt = 0;
    for (int i = 0; i < 4000; i++) {
        HRESULT hr = obj->lpVtbl->QueryInterface(obj, iid, slot);
        if (hr == S_OK) {
            IUnknown *got = (IUnknown *)*slot;
            CHECK(got != NULL, "%s race S_OK with NULL out", tag);
            if (got) got->lpVtbl->Release(got);
            ok_cnt++;
        } else if (hr == E_POINTER) {
            ep_cnt++;
        } else {
            CHECK(0, "%s race unexpected hr=0x%08lx", tag, (unsigned long)hr);
            break;
        }
    }
    InterlockedExchange(&ctx.stop, 1);
    if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
    ULONG r1 = get_refcount(obj);
    CHECK(r1 == r0, "%s race refcount leak: before=%lu after=%lu (ok=%d ep=%d)",
          tag, (unsigned long)r0, (unsigned long)r1, ok_cnt, ep_cnt);
    VirtualFree(slot, 0, MEM_RELEASE);
}

/* ---- Part 1: p2_launcher_ui_classes.cpp ---- */
static void test_p2_launcher(void **ro_out, void **na_out)
{
    /* CoCreateInstance (E_INVALIDARG) + IClassFactory::CreateInstance (E_POINTER) with RO/NOACCESS out */
    CHECK(CoCreateInstance(&kCLSID_UIAnimationManager, NULL, CLSCTX_INPROC_SERVER, &kIID_IUIAnimationManager, ro_out) == E_INVALIDARG,
          "CCI UIAnimManager RO");
    CHECK(CoCreateInstance(&kCLSID_UIAnimationManager, NULL, CLSCTX_INPROC_SERVER, &kIID_IUIAnimationManager, na_out) == E_INVALIDARG,
          "CCI UIAnimManager NA");
    IClassFactory *cf_uam = NULL;
    CHECK(CoGetClassObject(&kCLSID_UIAnimationManager, CLSCTX_INPROC_SERVER, NULL, &IID_IClassFactory, (void **)&cf_uam) == S_OK && cf_uam != NULL,
          "CoGetClassObject UIAnimManager");
    if (cf_uam) {
        CHECK(cf_uam->lpVtbl->CreateInstance(cf_uam, NULL, &kIID_IUIAnimationManager, ro_out) == E_POINTER,
              "CF::CreateInstance UIAnimManager RO");
        CHECK(cf_uam->lpVtbl->CreateInstance(cf_uam, NULL, &kIID_IUIAnimationManager, na_out) == E_POINTER,
              "CF::CreateInstance UIAnimManager NA");
        cf_uam->lpVtbl->Release(cf_uam);
    }

    /* UIAnimationManager: QI primary + tear-off (Manager2) + CreateAnimationVariable + CreateStoryboard + race */
    IUnknown *uam = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_UIAnimationManager, NULL, CLSCTX_INPROC_SERVER, &kIID_IUIAnimationManager, (void **)&uam);
    CHECK(SUCCEEDED(hr) && uam != NULL, "CoCreateInstance UIAnimationManager hr=0x%08lx", (unsigned long)hr);
    if (uam) {
        test_qi_faults("UIAnimManager", uam, &kIID_IUIAnimationManager, ro_out, na_out);
        test_qi_faults("UIAnimManager2-tearoff", uam, &kIID_IUIAnimationManager2, ro_out, na_out);
        test_qi_race("UIAnimManager", uam, &kIID_IUIAnimationManager);
        test_qi_race("UIAnimManager2", uam, &kIID_IUIAnimationManager2);

        typedef HRESULT (WINAPI *fn_CreateVar)(void *, double, void **);
        typedef HRESULT (WINAPI *fn_CreateSB)(void *, void **);
        void **vt = *(void ***)uam;
        fn_CreateVar pCreateVar = (fn_CreateVar)vt[3];
        fn_CreateSB  pCreateSB  = (fn_CreateSB)vt[5];
        CHECK(pCreateVar(uam, 1.0, NULL) == E_POINTER, "CreateAnimationVariable(NULL)");
        CHECK(pCreateVar(uam, 1.0, ro_out) == E_POINTER, "CreateAnimationVariable(RO)");
        CHECK(pCreateVar(uam, 1.0, na_out) == E_POINTER, "CreateAnimationVariable(NA)");
        CHECK(pCreateSB(uam, NULL) == E_POINTER, "CreateStoryboard(NULL)");
        CHECK(pCreateSB(uam, ro_out) == E_POINTER, "CreateStoryboard(RO)");
        CHECK(pCreateSB(uam, na_out) == E_POINTER, "CreateStoryboard(NA)");
        CHECK(uam->lpVtbl->Release(uam) == 0, "UIAnimManager final Release == 0");
    }

    /* ShellDispatch: QI + get_Application + get_Parent */
    IUnknown *sh = NULL;
    hr = CoCreateInstance(&kCLSID_Shell, NULL, CLSCTX_INPROC_SERVER, &kIID_IShellDispatch, (void **)&sh);
    CHECK(SUCCEEDED(hr) && sh != NULL, "CoCreateInstance Shell hr=0x%08lx", (unsigned long)hr);
    if (sh) {
        test_qi_faults("ShellDispatch", sh, &kIID_IShellDispatch, ro_out, na_out);
        typedef HRESULT (WINAPI *fn_GetDisp)(void *, void **);
        void **vt = *(void ***)sh;
        ULONG r0 = get_refcount(sh);
        CHECK(((fn_GetDisp)vt[7])(sh, NULL) == E_POINTER, "Shell::get_Application(NULL)");
        CHECK(((fn_GetDisp)vt[7])(sh, ro_out) == E_POINTER, "Shell::get_Application(RO)");
        CHECK(((fn_GetDisp)vt[7])(sh, na_out) == E_POINTER, "Shell::get_Application(NA)");
        CHECK(((fn_GetDisp)vt[8])(sh, ro_out) == E_POINTER, "Shell::get_Parent(RO)");
        CHECK(((fn_GetDisp)vt[8])(sh, na_out) == E_POINTER, "Shell::get_Parent(NA)");
        CHECK(get_refcount(sh) == r0, "Shell getters refcount intact");
        CHECK(sh->lpVtbl->Release(sh) == 0, "Shell final Release == 0");
    }

    /* KnownFolderManager: QI + GetFolderByName RO/NA */
    IUnknown *kfm = NULL;
    hr = CoCreateInstance(&kCLSID_KnownFolderManager, NULL, CLSCTX_INPROC_SERVER, &kIID_IKnownFolderManager, (void **)&kfm);
    CHECK(SUCCEEDED(hr) && kfm != NULL, "CoCreateInstance KnownFolderManager hr=0x%08lx", (unsigned long)hr);
    if (kfm) {
        test_qi_faults("KnownFolderManager", kfm, &kIID_IKnownFolderManager, ro_out, na_out);
        typedef HRESULT (WINAPI *fn_GetFolderByName)(void *, const WCHAR *, void **);
        void **vt = *(void ***)kfm;
        CHECK(((fn_GetFolderByName)vt[7])(kfm, L"Desktop", ro_out) == E_POINTER, "KFM::GetFolderByName(RO)");
        CHECK(((fn_GetFolderByName)vt[7])(kfm, L"Desktop", na_out) == E_POINTER, "KFM::GetFolderByName(NA)");
        CHECK(kfm->lpVtbl->Release(kfm) == 0, "KFM final Release == 0");
    }

    /* ShellBrowserWindow (CLSCTX_ALL): QI + get_Application/get_Parent */
    IUnknown *sbw = NULL;
    hr = CoCreateInstance(&kCLSID_ShellBrowserWindow, NULL, CLSCTX_ALL, &kIID_IWebBrowser2, (void **)&sbw);
    CHECK(SUCCEEDED(hr) && sbw != NULL, "CoCreateInstance ShellBrowserWindow hr=0x%08lx", (unsigned long)hr);
    if (sbw) {
        test_qi_faults("ShellBrowserWindow", sbw, &kIID_IWebBrowser2, ro_out, na_out);
        CHECK(sbw->lpVtbl->Release(sbw) == 0, "ShellBrowserWindow final Release == 0");
    }
}

/* ---- Part 2: p2_web_script_classes.cpp ---- */
static void test_p2_web_script(void **ro_out, void **na_out)
{
    /* CoCreateInstance (E_INVALIDARG) + IClassFactory::CreateInstance (E_POINTER) with RO/NOACCESS out */
    CHECK(CoCreateInstance(&kCLSID_Dictionary, NULL, CLSCTX_INPROC_SERVER, &kIID_IDictionary, ro_out) == E_INVALIDARG,
          "CCI Dictionary RO");
    CHECK(CoCreateInstance(&kCLSID_Dictionary, NULL, CLSCTX_INPROC_SERVER, &kIID_IDictionary, na_out) == E_INVALIDARG,
          "CCI Dictionary NA");
    IClassFactory *cf_dict = NULL;
    CHECK(CoGetClassObject(&kCLSID_Dictionary, CLSCTX_INPROC_SERVER, NULL, &IID_IClassFactory, (void **)&cf_dict) == S_OK && cf_dict != NULL,
          "CoGetClassObject Dictionary");
    if (cf_dict) {
        CHECK(cf_dict->lpVtbl->CreateInstance(cf_dict, NULL, &kIID_IDictionary, ro_out) == E_POINTER,
              "CF::CreateInstance Dictionary RO");
        CHECK(cf_dict->lpVtbl->CreateInstance(cf_dict, NULL, &kIID_IDictionary, na_out) == E_POINTER,
              "CF::CreateInstance Dictionary NA");
        cf_dict->lpVtbl->Release(cf_dict);
    }

    /* Dictionary: QI primary + IProvideClassInfo tear-off + _NewEnum + Enum::Clone + race */
    IUnknown *dict = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_Dictionary, NULL, CLSCTX_INPROC_SERVER, &kIID_IDictionary, (void **)&dict);
    CHECK(SUCCEEDED(hr) && dict != NULL, "CoCreateInstance Dictionary hr=0x%08lx", (unsigned long)hr);
    if (dict) {
        test_qi_faults("Dictionary", dict, &kIID_IDictionary, ro_out, na_out);
        test_qi_faults("Dictionary-PCI", dict, &kIID_IProvideClassInfo, ro_out, na_out);
        test_qi_race("Dictionary", dict, &kIID_IDictionary);
        test_qi_race("Dictionary-PCI", dict, &kIID_IProvideClassInfo);

        typedef HRESULT (WINAPI *fn_NewEnum)(void *, void **);
        void **vt = *(void ***)dict;
        /* IDispatch has 7 slots (0..6); _NewEnum is 14th method on IDictionary_ -> slot 7+13 = 20 */
        fn_NewEnum pNewEnum = (fn_NewEnum)vt[20];
        ULONG r0 = get_refcount(dict);
        CHECK(pNewEnum(dict, NULL) == E_POINTER, "Dictionary::_NewEnum(NULL)");
        CHECK(pNewEnum(dict, ro_out) == E_POINTER, "Dictionary::_NewEnum(RO)");
        CHECK(pNewEnum(dict, na_out) == E_POINTER, "Dictionary::_NewEnum(NA)");
        CHECK(get_refcount(dict) == r0, "Dictionary::_NewEnum refcount leak");

        IUnknown *en = NULL;
        CHECK(pNewEnum(dict, (void **)&en) == S_OK && en != NULL, "Dictionary::_NewEnum(RW)");
        if (en) {
            test_qi_faults("DictEnum", en, &IID_IUnknown, ro_out, na_out);
            typedef HRESULT (WINAPI *fn_Clone)(void *, void **);
            void **evt = *(void ***)en;
            CHECK(((fn_Clone)evt[6])(en, ro_out) == E_POINTER, "DictEnum::Clone(RO)");
            CHECK(((fn_Clone)evt[6])(en, na_out) == E_POINTER, "DictEnum::Clone(NA)");
            CHECK(en->lpVtbl->Release(en) == 0, "DictEnum final Release == 0");
        }
        CHECK(dict->lpVtbl->Release(dict) == 0, "Dictionary final Release == 0");
    }

    /* WshShell: QI + get_SpecialFolders + get_Environment + CreateShortcut */
    IUnknown *wsh = NULL;
    hr = CoCreateInstance(&kCLSID_WshShell, NULL, CLSCTX_INPROC_SERVER, &kIID_IWshShell3, (void **)&wsh);
    CHECK(SUCCEEDED(hr) && wsh != NULL, "CoCreateInstance WshShell hr=0x%08lx", (unsigned long)hr);
    if (wsh) {
        test_qi_faults("WshShell", wsh, &kIID_IWshShell3, ro_out, na_out);
        test_qi_faults("WshShell-PCI", wsh, &kIID_IProvideClassInfo, ro_out, na_out);
        typedef HRESULT (WINAPI *fn_GetOut)(void *, void **);
        typedef HRESULT (WINAPI *fn_GetEnv)(void *, VARIANT *, void **);
        typedef HRESULT (WINAPI *fn_CreateSc)(void *, BSTR, void **);
        void **vt = *(void ***)wsh;
        CHECK(((fn_GetOut)vt[7])(wsh, ro_out) == E_POINTER, "WshShell::get_SpecialFolders(RO)");
        CHECK(((fn_GetOut)vt[7])(wsh, na_out) == E_POINTER, "WshShell::get_SpecialFolders(NA)");
        CHECK(((fn_GetEnv)vt[8])(wsh, NULL, ro_out) == E_POINTER, "WshShell::get_Environment(RO)");
        CHECK(((fn_GetEnv)vt[8])(wsh, NULL, na_out) == E_POINTER, "WshShell::get_Environment(NA)");
        BSTR lnk = SysAllocString(L"C:\\test.lnk");
        CHECK(((fn_CreateSc)vt[11])(wsh, lnk, ro_out) == E_POINTER, "WshShell::CreateShortcut(RO)");
        CHECK(((fn_CreateSc)vt[11])(wsh, lnk, na_out) == E_POINTER, "WshShell::CreateShortcut(NA)");
        SysFreeString(lnk);
        CHECK(wsh->lpVtbl->Release(wsh) == 0, "WshShell final Release == 0");
    }

    /* VBScriptRegExp: QI + Execute RO/NA */
    IUnknown *re = NULL;
    hr = CoCreateInstance(&kCLSID_VBScriptRegExp, NULL, CLSCTX_INPROC_SERVER, &kIID_IRegExp2, (void **)&re);
    CHECK(SUCCEEDED(hr) && re != NULL, "CoCreateInstance RegExp hr=0x%08lx", (unsigned long)hr);
    if (re) {
        test_qi_faults("RegExp", re, &kIID_IRegExp2, ro_out, na_out);
        typedef HRESULT (WINAPI *fn_Exec)(void *, BSTR, void **);
        void **vt = *(void ***)re;
        /* IDispatch(0..6) + 8 get/put(7..14) -> Execute is slot 15 */
        BSTR s = SysAllocString(L"abc123");
        CHECK(((fn_Exec)vt[15])(re, s, ro_out) == E_POINTER, "RegExp::Execute(RO)");
        CHECK(((fn_Exec)vt[15])(re, s, na_out) == E_POINTER, "RegExp::Execute(NA)");
        SysFreeString(s);
        CHECK(re->lpVtbl->Release(re) == 0, "RegExp final Release == 0");
    }

    /* scrrun.dll DllGetClassObject RO/NA (both x64 & i386) */
    {
        HMODULE h_scr = LoadLibraryA("scrrun.dll");
        typedef HRESULT (WINAPI *fn_DGCO)(const GUID *, const GUID *, void **);
        fn_DGCO p_scr_dgco = h_scr ? (fn_DGCO)(void *)GetProcAddress(h_scr, "DllGetClassObject") : NULL;
        CHECK(p_scr_dgco != NULL, "scrrun.dll DllGetClassObject");
        if (p_scr_dgco) {
            CHECK(p_scr_dgco(&kCLSID_Dictionary, &IID_IClassFactory, ro_out) == E_POINTER, "scrrun DGCO RO");
            CHECK(p_scr_dgco(&kCLSID_Dictionary, &IID_IClassFactory, na_out) == E_POINTER, "scrrun DGCO NA");
        }
    }

    /* ScriptControl (32-bit WOW64-only on Win11): QI + get_Error RO/NA (0 ref leak) */
#ifndef _WIN64
    {
        HMODULE h_mssc = LoadLibraryA("msscript.ocx");
        typedef HRESULT (WINAPI *fn_DGCO)(const GUID *, const GUID *, void **);
        fn_DGCO p_mssc_dgco = h_mssc ? (fn_DGCO)(void *)GetProcAddress(h_mssc, "DllGetClassObject") : NULL;
        CHECK(p_mssc_dgco != NULL, "msscript.ocx DllGetClassObject");
        if (p_mssc_dgco) {
            CHECK(p_mssc_dgco(&kCLSID_ScriptControl, &IID_IClassFactory, ro_out) == E_POINTER, "msscript DGCO RO");
            CHECK(p_mssc_dgco(&kCLSID_ScriptControl, &IID_IClassFactory, na_out) == E_POINTER, "msscript DGCO NA");
        }
        IUnknown *sc = NULL;
        hr = CoCreateInstance(&kCLSID_ScriptControl, NULL, CLSCTX_INPROC_SERVER, &kIID_IScriptControl, (void **)&sc);
        CHECK(SUCCEEDED(hr) && sc != NULL, "CoCreateInstance ScriptControl hr=0x%08lx", (unsigned long)hr);
        if (sc) {
            test_qi_faults("ScriptControl", sc, &kIID_IScriptControl, ro_out, na_out);
            typedef HRESULT (WINAPI *fn_GetErr)(void *, void **);
            void **vt = *(void ***)sc;
            /* IDispatch(0..6) + 12 props(7..18) + get_Modules(19) + get_Error(20) */
            fn_GetErr pGetErr = (fn_GetErr)vt[20];
            IUnknown *err0 = NULL;
            CHECK(pGetErr(sc, (void **)&err0) == S_OK && err0 != NULL, "ScriptControl::get_Error(RW)");
            if (err0) {
                ULONG er0 = get_refcount(err0);
                CHECK(pGetErr(sc, ro_out) == E_POINTER, "ScriptControl::get_Error(RO)");
                CHECK(pGetErr(sc, na_out) == E_POINTER, "ScriptControl::get_Error(NA)");
                CHECK(get_refcount(err0) == er0, "ScriptControl::get_Error refcount leak on err_");
                err0->lpVtbl->Release(err0);
            }
            CHECK(sc->lpVtbl->Release(sc) == 0, "ScriptControl final Release == 0");
        }
    }
#endif

    /* MSITStore: ParseDisplayName -> MsitMoniker::Reduce / CommonPrefixWith / GetDisplayName RO/NA */
    IUnknown *pdn = NULL;
    hr = CoCreateInstance(&kCLSID_MSITStore, NULL, CLSCTX_INPROC_SERVER, &kIID_IParseDisplayName, (void **)&pdn);
    CHECK(SUCCEEDED(hr) && pdn != NULL, "CoCreateInstance MSITStore hr=0x%08lx", (unsigned long)hr);
    if (pdn) {
        test_qi_faults("MSITStore", pdn, &kIID_IParseDisplayName, ro_out, na_out);
        typedef HRESULT (WINAPI *fn_PDN)(void *, void *, WCHAR *, ULONG *, void **);
        void **vt = *(void ***)pdn;
        ULONG eaten = 0;
        WCHAR disp[] = L"@MSITStore:C:\\help.chm::/index.htm";
        CHECK(((fn_PDN)vt[3])(pdn, NULL, disp, &eaten, ro_out) == E_POINTER, "MSITStore::ParseDisplayName(RO)");
        CHECK(((fn_PDN)vt[3])(pdn, NULL, disp, &eaten, na_out) == E_POINTER, "MSITStore::ParseDisplayName(NA)");
        IUnknown *mk = NULL;
        CHECK(((fn_PDN)vt[3])(pdn, NULL, disp, &eaten, (void **)&mk) == S_OK && mk != NULL, "MSITStore::ParseDisplayName(RW)");
        if (mk) {
            test_qi_faults("MsitMoniker", mk, &IID_IUnknown, ro_out, na_out);
            /* IMoniker: IUnknown(0..2), IPersist(3), IPersistStream(4..7), BindToObject(8), BindToStorage(9), Reduce(10),
             * ComposeWith(11), Enum(12), IsEqual(13), Hash(14), IsRunning(15), GetTimeOfLastChange(16), Inverse(17),
             * CommonPrefixWith(18), RelativePathTo(19), GetDisplayName(20) */
            typedef HRESULT (WINAPI *fn_Reduce)(void *, void *, DWORD, void **, void **);
            typedef HRESULT (WINAPI *fn_CPW)(void *, void *, void **);
            typedef HRESULT (WINAPI *fn_GDN)(void *, void *, void *, WCHAR **);
            void **mvt = *(void ***)mk;
            ULONG mr0 = get_refcount(mk);
            CHECK(((fn_Reduce)mvt[10])(mk, NULL, 0, NULL, ro_out) == E_POINTER, "MsitMoniker::Reduce(RO)");
            CHECK(((fn_Reduce)mvt[10])(mk, NULL, 0, NULL, na_out) == E_POINTER, "MsitMoniker::Reduce(NA)");
            CHECK(((fn_CPW)mvt[18])(mk, mk, ro_out) == E_POINTER, "MsitMoniker::CommonPrefixWith(RO)");
            CHECK(((fn_CPW)mvt[18])(mk, mk, na_out) == E_POINTER, "MsitMoniker::CommonPrefixWith(NA)");
            CHECK(((fn_GDN)mvt[20])(mk, NULL, NULL, (WCHAR **)ro_out) == E_POINTER, "MsitMoniker::GetDisplayName(RO)");
            CHECK(((fn_GDN)mvt[20])(mk, NULL, NULL, (WCHAR **)na_out) == E_POINTER, "MsitMoniker::GetDisplayName(NA)");
            CHECK(get_refcount(mk) == mr0, "MsitMoniker refcount leak");
            CHECK(mk->lpVtbl->Release(mk) == 0, "MsitMoniker final Release == 0");
        }
        CHECK(pdn->lpVtbl->Release(pdn) == 0, "MSITStore final Release == 0");
    }

    /* VBScript IActiveScript -> AddScriptlet RO/NA + ScriptTypeInfoObj::GetNames(func n>0) + Bind RO/NA */
    {
        IUnknown *as = NULL;
        hr = CoCreateInstance(&kCLSID_VBScript, NULL, CLSCTX_INPROC_SERVER, &kIID_IActiveScript, (void **)&as);
        CHECK(SUCCEEDED(hr) && as != NULL, "CoCreateInstance VBScript hr=0x%08lx", (unsigned long)hr);
        if (as) {
            IUnknown *asp = NULL;
            hr = as->lpVtbl->QueryInterface(as, &kIID_IActiveScriptParse, (void **)&asp);
            CHECK(SUCCEEDED(hr) && asp != NULL, "VBScript QI IActiveScriptParse hr=0x%08lx", (unsigned long)hr);
            if (asp) {
                typedef HRESULT (WINAPI *fn_InitNew)(void *);
                typedef HRESULT (WINAPI *fn_AddScriptlet)(void *, const WCHAR *, const WCHAR *, const WCHAR *,
                    const WCHAR *, const WCHAR *, const WCHAR *, DWORD_PTR, ULONG, DWORD, BSTR *, EXCEPINFO *);
                typedef HRESULT (WINAPI *fn_ParseText)(void *, const WCHAR *, const WCHAR *, IUnknown *,
                    const WCHAR *, DWORD_PTR, ULONG, DWORD, VARIANT *, EXCEPINFO *);
                /* IActiveScript: SetScriptSite(3), GetScriptSite(4), SetScriptState(5), GetScriptState(6),
                 * Close(7), AddNamedItem(8), AddTypeLib(9), GetScriptDispatch(10) */
                typedef HRESULT (WINAPI *fn_SetSite)(void *, void *);
                typedef HRESULT (WINAPI *fn_SetState)(void *, LONG);
                typedef HRESULT (WINAPI *fn_GetDisp)(void *, const WCHAR *, IDispatch **);
                typedef HRESULT (WINAPI *fn_Close)(void *);
                void **avt = *(void ***)as;
                void **pvt = *(void ***)asp;
                CHECK(((fn_InitNew)pvt[3])(asp) == S_OK, "VBScript InitNew");
                CHECK(((fn_SetSite)avt[3])(as, &g_min_site) == S_OK, "VBScript SetScriptSite");
                CHECK(((fn_AddScriptlet)pvt[4])(asp, L"fn1", L"x = 1", NULL, NULL, NULL, NULL,
                    0, 0, 0, (BSTR *)ro_out, NULL) == E_POINTER, "AddScriptlet(RO)");
                CHECK(((fn_AddScriptlet)pvt[4])(asp, L"fn1", L"x = 1", NULL, NULL, NULL, NULL,
                    0, 0, 0, (BSTR *)na_out, NULL) == E_POINTER, "AddScriptlet(NA)");
                CHECK(((fn_ParseText)pvt[5])(asp, L"Function Add(a, b)\n Add = a + b\nEnd Function\n",
                    NULL, NULL, NULL, 0, 0, 0, NULL, NULL) == S_OK, "VBScript ParseScriptText");
                CHECK(((fn_SetState)avt[5])(as, 1 /* SCRIPTSTATE_STARTED */) == S_OK, "VBScript SetScriptState(STARTED)");
                IDispatch *disp = NULL;
                CHECK(((fn_GetDisp)avt[10])(as, NULL, &disp) == S_OK && disp != NULL, "VBScript GetScriptDispatch");
                if (disp) {
                    LPOLESTR fn_name = (LPOLESTR)L"Add";
                    DISPID did = DISPID_UNKNOWN;
                    CHECK(disp->lpVtbl->GetIDsOfNames(disp, &IID_NULL, &fn_name, 1, 0, &did) == S_OK,
                        "VBScript GetIDsOfNames(Add)");
                    ITypeInfo *ti = NULL;
                    CHECK(disp->lpVtbl->GetTypeInfo(disp, 0, 0, &ti) == S_OK && ti != NULL,
                        "VBScript GetTypeInfo");
                    if (ti) {
                        BSTR names[4] = { NULL, NULL, NULL, NULL };
                        UINT cnt = 0;
                        hr = ti->lpVtbl->GetNames(ti, did, names, 4, &cnt);
                        CHECK(hr == S_OK && cnt == 3, "ScriptTypeInfo::GetNames(Add) hr=0x%08lx cnt=%u",
                            (unsigned long)hr, cnt);
                        if (cnt >= 3) {
                            CHECK(names[0] && wcscmp(names[0], L"Add") == 0, "GetNames[0]==Add");
                            CHECK(names[1] && wcscmp(names[1], L"a") == 0, "GetNames[1]==a");
                            CHECK(names[2] && wcscmp(names[2], L"b") == 0, "GetNames[2]==b");
                        }
                        for (UINT i = 0; i < cnt && i < 4; i++) SysFreeString(names[i]);
                        CHECK(ti->lpVtbl->GetNames(ti, did, (BSTR *)ro_out, 4, &cnt) == E_INVALIDARG,
                            "ScriptTypeInfo::GetNames(rg=RO)");
                        CHECK(ti->lpVtbl->GetNames(ti, did, names, 4, (UINT *)ro_out) == E_INVALIDARG,
                            "ScriptTypeInfo::GetNames(cnt=RO)");
                        ITypeComp *tc = NULL;
                        CHECK(ti->lpVtbl->GetTypeComp(ti, &tc) == S_OK && tc != NULL, "ScriptTypeInfo::GetTypeComp");
                        if (tc) {
                            DESCKIND dk = DESCKIND_NONE;
                            BINDPTR bp = { NULL };
                            ITypeInfo *bti = NULL;
                            CHECK(tc->lpVtbl->Bind(tc, fn_name, 0, 0, (ITypeInfo **)ro_out, &dk, &bp) == E_INVALIDARG,
                                "ScriptTypeComp::Bind(ppTInfo=RO)");
                            CHECK(tc->lpVtbl->Bind(tc, fn_name, 0, 0, &bti, (DESCKIND *)ro_out, &bp) == E_INVALIDARG,
                                "ScriptTypeComp::Bind(pDescKind=RO)");
                            CHECK(tc->lpVtbl->Bind(tc, fn_name, 0, 0, &bti, &dk, (BINDPTR *)ro_out) == E_INVALIDARG,
                                "ScriptTypeComp::Bind(pBindPtr=RO)");
                            hr = tc->lpVtbl->Bind(tc, fn_name, 0, 0, &bti, &dk, &bp);
                            CHECK(hr == S_OK && bti != NULL && dk == DESCKIND_FUNCDESC && bp.lpfuncdesc != NULL,
                                "ScriptTypeComp::Bind(Add) hr=0x%08lx dk=%d", (unsigned long)hr, (int)dk);
                            if (bti && bp.lpfuncdesc) bti->lpVtbl->ReleaseFuncDesc(bti, bp.lpfuncdesc);
                            if (bti) bti->lpVtbl->Release(bti);
                            tc->lpVtbl->Release(tc);
                        }
                        ti->lpVtbl->Release(ti);
                    }
                    disp->lpVtbl->Release(disp);
                }
                ((fn_Close)avt[7])(as);
                asp->lpVtbl->Release(asp);
            }
            CHECK(as->lpVtbl->Release(as) == 0, "VBScript final Release == 0");
        }
    }
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%08lx", (unsigned long)hr);

    void **ro_out = alloc_ro_slot();
    void **na_out = alloc_noaccess_slot();
    CHECK(ro_out != NULL && na_out != NULL, "alloc RO/NOACCESS slots");
    if (ro_out && na_out) {
        test_p2_launcher(ro_out, na_out);
        test_p2_web_script(ro_out, na_out);
    }
    if (ro_out) VirtualFree(ro_out, 0, MEM_RELEASE);
    if (na_out) VirtualFree(na_out, 0, MEM_RELEASE);
    CoUninitialize();

    if (g_fail) {
        fprintf(stderr, "TEST_H85_P3_COM2_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H85_P3_COM2_1440 OK\n");
    return 0;
}
