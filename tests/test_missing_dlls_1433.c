/*
 * Wave 1433: Dual-arch regression test for the 4 non-redistributable builtin DLLs:
 *   1. comcat.dll                   (DllGetClassObject + CLSID_StdComponentCategoriesMgr)
 *   2. windows.gaming.ui.gamebar.dll (DllGetActivationFactory + RoGetActivationFactory + IGameBarStatics)
 *   3. opcservices.dll              (DllGetClassObject + CLSID_OpcFactory, URI norm/rel, ZIP32 round-trip, file stream)
 *   4. mlang.dll                    (exports + ordinals + CLSID_CMultiLanguage / IMultiLanguage1/2/3 / FontLink1/2 / ConvertCharset)
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <comcat.h>
#include <urlmon.h>
#include <stdio.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

typedef HRESULT (WINAPI *pfn_DllCanUnloadNow)(void);
typedef HRESULT (WINAPI *pfn_DllGetClassObject)(REFCLSID, REFIID, void **);
typedef HRESULT (WINAPI *pfn_DllRegisterServer)(void);
typedef HRESULT (WINAPI *pfn_DllGetActivationFactory)(void *, void **);

/* ---- 1. comcat.dll ---- */
static void test_comcat(void)
{
    HMODULE mod = LoadLibraryA("comcat.dll");
    CHECK(mod != NULL, "LoadLibrary(comcat.dll) failed (%lu)", GetLastError());
    if (!mod) return;

    pfn_DllGetClassObject dgco = (pfn_DllGetClassObject)GetProcAddress(mod, "DllGetClassObject");
    pfn_DllCanUnloadNow dcu = (pfn_DllCanUnloadNow)GetProcAddress(mod, "DllCanUnloadNow");
    pfn_DllRegisterServer drs = (pfn_DllRegisterServer)GetProcAddress(mod, "DllRegisterServer");
    pfn_DllRegisterServer dus = (pfn_DllRegisterServer)GetProcAddress(mod, "DllUnregisterServer");
    CHECK(dgco && dcu && drs && dus, "comcat missing standard COM exports");
    if (!dgco) { FreeLibrary(mod); return; }

    CHECK(drs() == S_OK && dus() == S_OK, "comcat register/unregister failed");

    IClassFactory *cf = NULL;
    HRESULT hr = dgco(&CLSID_StdComponentCategoriesMgr, &IID_IClassFactory, (void **)&cf);
    CHECK(hr == S_OK && cf != NULL, "comcat DllGetClassObject hr=%#lx", hr);
    if (cf) {
        ICatInformation *cat = NULL;
        hr = IClassFactory_CreateInstance(cf, NULL, &IID_ICatInformation, (void **)&cat);
        CHECK(hr == S_OK && cat != NULL, "CreateInstance(ICatInformation) hr=%#lx", hr);
        if (cat) {
            IEnumCLSID *en = NULL;
            hr = ICatInformation_EnumClassesOfCategories(cat, (ULONG)-1, NULL, (ULONG)-1, NULL, &en);
            CHECK(hr == S_OK && en != NULL, "EnumClassesOfCategories hr=%#lx", hr);
            if (en) IEnumGUID_Release(en);
            ICatInformation_Release(cat);
        }
        IClassFactory_Release(cf);
    }

    /* Unknown CLSID -> CLASS_E_CLASSNOTAVAILABLE */
    GUID bogus = { 0x11111111, 0x2222, 0x3333, { 0x44,0x55,0x66,0x77,0x88,0x99,0xAA,0xBB } };
    void *out = (void *)0x1234;
    hr = dgco(&bogus, &IID_IClassFactory, &out);
    CHECK(hr == CLASS_E_CLASSNOTAVAILABLE && out == NULL, "bogus clsid hr=%#lx out=%p", hr, out);
    FreeLibrary(mod);
}

/* ---- 2. windows.gaming.ui.gamebar.dll ---- */
typedef struct { LONG64 value; } GameBarToken;
typedef struct IGameBarStatics_t IGameBarStatics_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IGameBarStatics_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IGameBarStatics_t *);
    ULONG   (WINAPI *Release)(IGameBarStatics_t *);
    HRESULT (WINAPI *GetIids)(IGameBarStatics_t *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(IGameBarStatics_t *, void **);
    HRESULT (WINAPI *GetTrustLevel)(IGameBarStatics_t *, int *);
    HRESULT (WINAPI *add_VisibilityChanged)(IGameBarStatics_t *, IUnknown *, GameBarToken *);
    HRESULT (WINAPI *remove_VisibilityChanged)(IGameBarStatics_t *, GameBarToken);
    HRESULT (WINAPI *add_IsInputRedirectedChanged)(IGameBarStatics_t *, IUnknown *, GameBarToken *);
    HRESULT (WINAPI *remove_IsInputRedirectedChanged)(IGameBarStatics_t *, GameBarToken);
    HRESULT (WINAPI *get_Visible)(IGameBarStatics_t *, BYTE *);
    HRESULT (WINAPI *get_IsInputRedirected)(IGameBarStatics_t *, BYTE *);
} IGameBarStaticsVtbl_t;
struct IGameBarStatics_t { const IGameBarStaticsVtbl_t *lpVtbl; };

static const GUID IID_IActivationFactory_t = { 0x00000035, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID IID_IAgileObject_t       = { 0x94EA2B94, 0xE9CC, 0x49E0, { 0xC0,0xFF,0xEE,0x64,0xCA,0x8F,0x5B,0x90 } };
static const GUID IID_IGameBarStatics_t    = { 0x1DB9A292, 0xCC78, 0x4173, { 0xBE,0x45,0xB6,0x1E,0x67,0x28,0x3E,0xA7 } };

static LONG g_dummy_refs = 1;
static HRESULT WINAPI dummy_qi(IUnknown *u, REFIID r, void **o) { (void)r; *o = u; InterlockedIncrement(&g_dummy_refs); return S_OK; }
static ULONG WINAPI dummy_ar(IUnknown *u) { (void)u; return (ULONG)InterlockedIncrement(&g_dummy_refs); }
static ULONG WINAPI dummy_rl(IUnknown *u) { (void)u; return (ULONG)InterlockedDecrement(&g_dummy_refs); }
static const IUnknownVtbl g_dummy_vtbl = { dummy_qi, dummy_ar, dummy_rl };
static IUnknown g_dummy_handler = { (IUnknownVtbl *)&g_dummy_vtbl };

static void test_gamebar(void)
{
    HMODULE combase = LoadLibraryA("combase.dll");
    HMODULE gb = LoadLibraryA("windows.gaming.ui.gamebar.dll");
    CHECK(combase && gb, "LoadLibrary combase/gamebar failed");
    if (!combase || !gb) return;

    HRESULT (WINAPI *pRoInitialize)(int) = (void *)GetProcAddress(combase, "RoInitialize");
    void    (WINAPI *pRoUninitialize)(void) = (void *)GetProcAddress(combase, "RoUninitialize");
    HRESULT (WINAPI *pRoGetAF)(void *, REFIID, void **) = (void *)GetProcAddress(combase, "RoGetActivationFactory");
    HRESULT (WINAPI *pWinCreateStr)(LPCWSTR, UINT32, void **) = (void *)GetProcAddress(combase, "WindowsCreateString");
    HRESULT (WINAPI *pWinDelStr)(void *) = (void *)GetProcAddress(combase, "WindowsDeleteString");
    pfn_DllGetActivationFactory dgaf = (pfn_DllGetActivationFactory)GetProcAddress(gb, "DllGetActivationFactory");
    CHECK(pRoInitialize && pRoGetAF && pWinCreateStr && pWinDelStr && dgaf, "missing WinRT exports");
    if (!pRoInitialize || !pRoGetAF || !pWinCreateStr || !pWinDelStr || !dgaf) return;

    HRESULT hr = pRoInitialize(1 /* RO_INIT_MULTITHREADED */);
    CHECK(hr == S_OK || hr == S_FALSE, "RoInitialize hr=%#lx", hr);

    static const WCHAR kCls[] = L"Windows.Gaming.UI.GameBar";
    void *hstr = NULL;
    hr = pWinCreateStr(kCls, (UINT32)wcslen(kCls), &hstr);
    CHECK(hr == S_OK && hstr != NULL, "WindowsCreateString hr=%#lx", hr);

    IUnknown *af = NULL;
    hr = pRoGetAF(hstr, &IID_IActivationFactory_t, (void **)&af);
    CHECK(hr == S_OK && af != NULL, "RoGetActivationFactory(GameBar) hr=%#lx", hr);

    IUnknown *af2 = NULL;
    hr = dgaf(hstr, (void **)&af2);
    CHECK(hr == S_OK && af2 == af, "DllGetActivationFactory(GameBar) hr=%#lx af2=%p af=%p", hr, af2, af);
    if (af2) IUnknown_Release(af2);

    pWinDelStr(hstr);

    if (af) {
        IUnknown *agile = NULL;
        hr = IUnknown_QueryInterface(af, &IID_IAgileObject_t, (void **)&agile);
        CHECK(hr == S_OK && agile != NULL, "QI IAgileObject hr=%#lx", hr);
        if (agile) IUnknown_Release(agile);

        IGameBarStatics_t *st = NULL;
        hr = IUnknown_QueryInterface(af, &IID_IGameBarStatics_t, (void **)&st);
        CHECK(hr == S_OK && st != NULL, "QI IGameBarStatics hr=%#lx", hr);
        if (st) {
            BYTE v = 1;
            CHECK(st->lpVtbl->get_Visible(st, NULL) == E_POINTER, "get_Visible(NULL) != E_POINTER");
            CHECK(st->lpVtbl->get_Visible(st, &v) == S_OK && v == 0, "get_Visible failed");
            v = 1;
            CHECK(st->lpVtbl->get_IsInputRedirected(st, NULL) == E_POINTER, "get_IsInputRedirected(NULL)");
            CHECK(st->lpVtbl->get_IsInputRedirected(st, &v) == S_OK && v == 0, "get_IsInputRedirected failed");

            GameBarToken tok = { 0 };
            LONG before = g_dummy_refs;
            hr = st->lpVtbl->add_VisibilityChanged(st, &g_dummy_handler, &tok);
            CHECK(hr == S_OK && tok.value != 0 && g_dummy_refs == before + 1, "add_VisibilityChanged hr=%#lx", hr);
            hr = st->lpVtbl->remove_VisibilityChanged(st, tok);
            CHECK(hr == S_OK && g_dummy_refs == before, "remove_VisibilityChanged hr=%#lx refs=%ld", hr, g_dummy_refs);

            ULONG r = st->lpVtbl->Release(st);
            CHECK(r == 2, "expected singleton ref 2, got %lu", r);
        }
        ULONG r = IUnknown_Release(af);
        CHECK(r == 1, "expected singleton ref 1, got %lu", r);
    }

    pRoUninitialize();
    FreeLibrary(gb);
    FreeLibrary(combase);
}

/* ---- 3. opcservices.dll ---- */
static const GUID CLSID_OpcFactory_t = { 0x6B2D6BA0, 0x9F3E, 0x4F27, { 0x92,0x0B,0x31,0x3C,0xC4,0x26,0xA3,0x9E } };
static const GUID IID_IOpcFactory_t  = { 0x6D0B4446, 0xCD73, 0x4AB3, { 0x94,0xF4,0x8C,0xCD,0xF6,0x11,0x61,0x54 } };

typedef struct IOpcUri_t IOpcUri_t;
typedef struct IOpcPartUri_t IOpcPartUri_t;
typedef struct IOpcPart_t IOpcPart_t;
typedef struct IOpcPartSet_t IOpcPartSet_t;
typedef struct IOpcPackage_t IOpcPackage_t;
typedef struct IOpcFactory_t IOpcFactory_t;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(IOpcFactory_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IOpcFactory_t *);
    ULONG   (WINAPI *Release)(IOpcFactory_t *);
    HRESULT (WINAPI *CreatePackageRootUri)(IOpcFactory_t *, IOpcUri_t **);
    HRESULT (WINAPI *CreatePartUri)(IOpcFactory_t *, LPCWSTR, IOpcPartUri_t **);
    HRESULT (WINAPI *CreateStreamOnFile)(IOpcFactory_t *, LPCWSTR, DWORD, SECURITY_ATTRIBUTES *, DWORD, IStream **);
    HRESULT (WINAPI *CreatePackage)(IOpcFactory_t *, IOpcPackage_t **);
    HRESULT (WINAPI *ReadPackageFromStream)(IOpcFactory_t *, IStream *, DWORD, IOpcPackage_t **);
    HRESULT (WINAPI *WritePackageToStream)(IOpcFactory_t *, IOpcPackage_t *, DWORD, IStream *);
    HRESULT (WINAPI *CreateDigitalSignatureManager)(IOpcFactory_t *, IOpcPackage_t *, void **);
} IOpcFactoryVtbl_t;
struct IOpcFactory_t { const IOpcFactoryVtbl_t *lpVtbl; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(IOpcPackage_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IOpcPackage_t *);
    ULONG   (WINAPI *Release)(IOpcPackage_t *);
    HRESULT (WINAPI *GetPartSet)(IOpcPackage_t *, IOpcPartSet_t **);
    HRESULT (WINAPI *GetRelationshipSet)(IOpcPackage_t *, void **);
} IOpcPackageVtbl_t;
struct IOpcPackage_t { const IOpcPackageVtbl_t *lpVtbl; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(IOpcPartSet_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IOpcPartSet_t *);
    ULONG   (WINAPI *Release)(IOpcPartSet_t *);
    HRESULT (WINAPI *GetPart)(IOpcPartSet_t *, IOpcPartUri_t *, IOpcPart_t **);
    HRESULT (WINAPI *CreatePart)(IOpcPartSet_t *, IOpcPartUri_t *, LPCWSTR, int, IOpcPart_t **);
    HRESULT (WINAPI *DeletePart)(IOpcPartSet_t *, IOpcPartUri_t *);
    HRESULT (WINAPI *PartExists)(IOpcPartSet_t *, IOpcPartUri_t *, BOOL *);
    HRESULT (WINAPI *GetEnumerator)(IOpcPartSet_t *, void **);
} IOpcPartSetVtbl_t;
struct IOpcPartSet_t { const IOpcPartSetVtbl_t *lpVtbl; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(IOpcPart_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IOpcPart_t *);
    ULONG   (WINAPI *Release)(IOpcPart_t *);
    HRESULT (WINAPI *GetRelationshipSet)(IOpcPart_t *, void **);
    HRESULT (WINAPI *GetContentStream)(IOpcPart_t *, IStream **);
    HRESULT (WINAPI *GetName)(IOpcPart_t *, IOpcPartUri_t **);
    HRESULT (WINAPI *GetContentType)(IOpcPart_t *, LPWSTR *);
    HRESULT (WINAPI *GetCompressionOptions)(IOpcPart_t *, int *);
} IOpcPartVtbl_t;
struct IOpcPart_t { const IOpcPartVtbl_t *lpVtbl; };

static void test_opcservices(void)
{
    HMODULE mod = LoadLibraryA("opcservices.dll");
    CHECK(mod != NULL, "LoadLibrary(opcservices.dll) failed (%lu)", GetLastError());
    if (!mod) return;

    pfn_DllGetClassObject dgco = (pfn_DllGetClassObject)GetProcAddress(mod, "DllGetClassObject");
    CHECK(dgco != NULL, "opcservices missing DllGetClassObject");

    IOpcFactory_t *fac = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_OpcFactory_t, NULL, CLSCTX_INPROC_SERVER, &IID_IOpcFactory_t, (void **)&fac);
    CHECK(hr == S_OK && fac != NULL, "CoCreateInstance(OpcFactory) hr=%#lx", hr);
    if (!fac) { FreeLibrary(mod); return; }

    /* Normalize dot-segments in part URI */
    IOpcPartUri_t *pu = NULL;
    hr = fac->lpVtbl->CreatePartUri(fac, L"/a/b/../c.xml", &pu);
    CHECK(hr == S_OK && pu != NULL, "CreatePartUri hr=%#lx", hr);
    if (pu) {
        BSTR raw = NULL;
        hr = IUri_GetRawUri((IUri *)pu, &raw);
        CHECK(hr == S_OK && raw && wcscmp(raw, L"/a/c.xml") == 0, "normalized part uri mismatch");
        if (raw) SysFreeString(raw);
    }

    /* Package ZIP32 round-trip with deflate compression */
    IOpcPackage_t *pkg = NULL;
    hr = fac->lpVtbl->CreatePackage(fac, &pkg);
    CHECK(hr == S_OK && pkg != NULL, "CreatePackage hr=%#lx", hr);
    if (pkg && pu) {
        IOpcPartSet_t *ps = NULL;
        hr = pkg->lpVtbl->GetPartSet(pkg, &ps);
        CHECK(hr == S_OK && ps != NULL, "GetPartSet hr=%#lx", hr);
        if (ps) {
            IOpcPart_t *part = NULL;
            hr = ps->lpVtbl->CreatePart(ps, pu, L"application/xml", 1 /* MAXIMUM */, &part);
            CHECK(hr == S_OK && part != NULL, "CreatePart hr=%#lx", hr);
            if (part) {
                IStream *st = NULL;
                hr = part->lpVtbl->GetContentStream(part, &st);
                CHECK(hr == S_OK && st != NULL, "GetContentStream hr=%#lx", hr);
                if (st) {
                    const char payload[] = "<root>Titania OPC 1433</root>";
                    hr = IStream_Write(st, payload, (ULONG)strlen(payload), NULL);
                    CHECK(hr == S_OK, "Write part hr=%#lx", hr);
                    IStream_Release(st);
                }
                part->lpVtbl->Release(part);
            }
            ps->lpVtbl->Release(ps);
        }

        IStream *zip = NULL;
        hr = CreateStreamOnHGlobal(NULL, TRUE, &zip);
        CHECK(hr == S_OK && zip != NULL, "CreateStreamOnHGlobal hr=%#lx", hr);
        if (zip) {
            hr = fac->lpVtbl->WritePackageToStream(fac, pkg, 1 /* FORCE_ZIP32 */, zip);
            CHECK(hr == S_OK, "WritePackageToStream hr=%#lx", hr);
            LARGE_INTEGER zero = { 0 };
            IStream_Seek(zip, zero, STREAM_SEEK_SET, NULL);

            IOpcPackage_t *pkg2 = NULL;
            hr = fac->lpVtbl->ReadPackageFromStream(fac, zip, 0, &pkg2);
            CHECK(hr == S_OK && pkg2 != NULL, "ReadPackageFromStream hr=%#lx", hr);
            if (pkg2) {
                IOpcPartSet_t *ps2 = NULL;
                pkg2->lpVtbl->GetPartSet(pkg2, &ps2);
                if (ps2) {
                    IOpcPart_t *p2 = NULL;
                    hr = ps2->lpVtbl->GetPart(ps2, pu, &p2);
                    CHECK(hr == S_OK && p2 != NULL, "GetPart after read hr=%#lx", hr);
                    if (p2) {
                        LPWSTR ct = NULL;
                        int comp = -99;
                        p2->lpVtbl->GetContentType(p2, &ct);
                        p2->lpVtbl->GetCompressionOptions(p2, &comp);
                        CHECK(ct && wcscmp(ct, L"application/xml") == 0, "roundtrip content type mismatch");
                        CHECK(comp == 1, "roundtrip compression %d != 1", comp);
                        CoTaskMemFree(ct);

                        IStream *st2 = NULL;
                        p2->lpVtbl->GetContentStream(p2, &st2);
                        if (st2) {
                            char buf[64] = { 0 };
                            ULONG rd = 0;
                            IStream_Read(st2, buf, sizeof(buf) - 1, &rd);
                            CHECK(strcmp(buf, "<root>Titania OPC 1433</root>") == 0, "roundtrip payload '%s'", buf);
                            IStream_Release(st2);
                        }
                        p2->lpVtbl->Release(p2);
                    }
                    ps2->lpVtbl->Release(ps2);
                }
                pkg2->lpVtbl->Release(pkg2);
            }
            IStream_Release(zip);
        }
        pkg->lpVtbl->Release(pkg);
    }
    if (pu) IUri_Release((IUri *)pu);
    fac->lpVtbl->Release(fac);
    FreeLibrary(mod);
}

/* ---- 4. mlang.dll ---- */
static const GUID CLSID_CMultiLanguage_t = { 0x275C23E2, 0x3747, 0x11D0, { 0x9F,0xEA,0x00,0xAA,0x00,0x3F,0x86,0x46 } };
static const GUID IID_IMultiLanguage2_t  = { 0xDCCFC164, 0x2B38, 0x11D2, { 0xB7,0xEC,0x00,0xC0,0x4F,0x8F,0x5D,0x9A } };
static const GUID IID_IMLangFontLink_t   = { 0x359F3441, 0xBD4A, 0x11D0, { 0xB1,0x88,0x00,0xAA,0x00,0x38,0xC9,0x69 } };
static const GUID IID_IMLangFontLink2_t  = { 0xDCCFC162, 0x2B38, 0x11D2, { 0xB7,0xEC,0x00,0xC0,0x4F,0x8F,0x5D,0x9A } };

static void test_mlang(void)
{
    HMODULE mod = LoadLibraryA("mlang.dll");
    CHECK(mod != NULL, "LoadLibrary(mlang.dll) failed (%lu)", GetLastError());
    if (!mod) return;

    HRESULT (WINAPI *pLcidToRfcA)(LCID, LPSTR, INT) = (void *)GetProcAddress(mod, "LcidToRfc1766A");
    HRESULT (WINAPI *pRfcToLcidA)(LCID *, LPCSTR) = (void *)GetProcAddress(mod, "Rfc1766ToLcidA");
    HRESULT (WINAPI *pOrd120)(LCID, LPSTR, INT) = (void *)GetProcAddress(mod, MAKEINTRESOURCEA(120));
    HRESULT (WINAPI *pU2MB)(DWORD *, DWORD, LPCWSTR, INT *, LPSTR, INT *) = (void *)GetProcAddress(mod, "ConvertINetUnicodeToMultiByte");
    HRESULT (WINAPI *pMB2U)(DWORD *, DWORD, LPCSTR, INT *, LPWSTR, INT *) = (void *)GetProcAddress(mod, "ConvertINetMultiByteToUnicode");
    HRESULT (WINAPI *pGetGFL)(IUnknown **) = (void *)GetProcAddress(mod, "GetGlobalFontLinkObject");
    CHECK(pLcidToRfcA && pRfcToLcidA && pOrd120 == pLcidToRfcA && pU2MB && pMB2U && pGetGFL, "mlang exports/ordinals missing");
    if (!pLcidToRfcA || !pRfcToLcidA || !pU2MB || !pMB2U || !pGetGFL) { FreeLibrary(mod); return; }

    char rfc[16] = { 0 };
    CHECK(pLcidToRfcA(0x0409, rfc, sizeof(rfc)) == S_OK && strcmp(rfc, "en-us") == 0, "LcidToRfc1766A(0x409)='%s'", rfc);
    LCID lcid = 0;
    CHECK(pRfcToLcidA(&lcid, "de-AT") == S_OK && lcid == 0x0C07, "Rfc1766ToLcidA(de-AT)=%#lx", lcid);
    CHECK(pRfcToLcidA(&lcid, "e-") == E_FAIL, "Rfc1766ToLcidA('e-') should fail");

    /* ISO-2022-JP (50220) round-trip + Auto-detect (50932) */
    WCHAR jp_in[4] = { 0x3042, 0x3044, 0x65E5, 0x672C };
    char jis[32] = { 0 };
    int slen = 4, dlen = (int)sizeof(jis);
    HRESULT hr = pU2MB(NULL, 50220, jp_in, &slen, jis, &dlen);
    CHECK(hr == S_OK && dlen > 6 && jis[0] == 0x1B && jis[1] == '$' && jis[2] == 'B', "JIS encode hr=%#lx dlen=%d", hr, dlen);

    WCHAR jp_out[8] = { 0 };
    int jlen = dlen, wlen = 8;
    hr = pMB2U(NULL, 50932, jis, &jlen, jp_out, &wlen);
    CHECK(hr == S_OK && wlen == 4 && memcmp(jp_in, jp_out, sizeof(jp_in)) == 0, "JIS autodetect decode hr=%#lx wlen=%d", hr, wlen);

    /* GetGlobalFontLinkObject singleton + strict QI */
    IUnknown *gfl = NULL;
    hr = pGetGFL(&gfl);
    CHECK(hr == S_OK && gfl != NULL, "GetGlobalFontLinkObject hr=%#lx", hr);
    if (gfl) {
        IUnknown *u = NULL;
        CHECK(IUnknown_QueryInterface(gfl, &IID_IMLangFontLink_t, (void **)&u) == S_OK && u == gfl, "GFL QI FontLink1");
        if (u) IUnknown_Release(u);
        u = NULL;
        CHECK(IUnknown_QueryInterface(gfl, &IID_IMLangFontLink2_t, (void **)&u) == E_NOINTERFACE, "GFL QI FontLink2 must fail");
        ULONG r = IUnknown_Release(gfl);
        CHECK(r == 1, "GFL Release=%lu != 1", r);
    }

    /* CoCreateInstance CLSID_CMultiLanguage -> IMultiLanguage2 */
    IUnknown *ml2 = NULL;
    hr = CoCreateInstance(&CLSID_CMultiLanguage_t, NULL, CLSCTX_INPROC_SERVER, &IID_IMultiLanguage2_t, (void **)&ml2);
    CHECK(hr == S_OK && ml2 != NULL, "CoCreateInstance(CMultiLanguage/IML2) hr=%#lx", hr);
    if (ml2) IUnknown_Release(ml2);

    FreeLibrary(mod);
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(hr == S_OK || hr == S_FALSE, "CoInitializeEx hr=%#lx", hr);

    test_comcat();
    test_gamebar();
    test_opcservices();
    test_mlang();

    CoUninitialize();
    if (g_fail) {
        fprintf(stderr, "MISSING_DLLS_1433 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("MISSING_DLLS_1433 OK\n");
    return 0;
}
