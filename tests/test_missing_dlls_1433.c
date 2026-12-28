/*
 * Wave 1433: Dual-arch regression test for the 4 non-redistributable builtin DLLs:
 *   1. comcat.dll                   (DllGetClassObject + CLSID_StdComponentCategoriesMgr)
 *   2. windows.gaming.ui.gamebar.dll (DllGetActivationFactory + RoGetActivationFactory + IGameBarStatics + extra Release)
 *   3. opcservices.dll              (CLSID_OpcFactory, URI norm, ZIP32 round-trip + 0-byte compressed part,
 *                                    ZIP bomb caps, over-reporting IStream, PartContentStream bounds, XML comments/quotes)
 *   4. mlang.dll                    (exports + ordinals + CP 1200 byte-length ConvertINetString, Japanese JIS/auto,
 *                                    IEnumCodePage::Skip(0xFFFFFFFF), unwritable out-ptrs, GlobalFontLink extra Release,
 *                                    over-reporting/failing-Seek IStream in DetectOutboundCodePageInIStream)
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <comcat.h>
#include <urlmon.h>
#include <stdio.h>
#include <stdint.h>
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

/* ---- Malicious / edge-case guest IStream ---- */
static int g_bad_seek_calls = 0;
static int g_bad_read_mode = 0; /* 0 = over-report got > cb, 1 = normal data + failing Seek */

static HRESULT WINAPI bad_stm_qi(IStream *s, REFIID r, void **o) { (void)s; (void)r; *o = NULL; return E_NOINTERFACE; }
static ULONG   WINAPI bad_stm_ar(IStream *s) { (void)s; return 2; }
static ULONG   WINAPI bad_stm_rl(IStream *s) { (void)s; return 1; }
static HRESULT WINAPI bad_stm_read(IStream *s, void *pv, ULONG cb, ULONG *pcb)
{
    (void)s; (void)pv;
    if (g_bad_read_mode == 0) {
        if (pcb) *pcb = cb + 4096; /* illegal over-report > buffer size */
        return S_OK;
    }
    if (pcb) *pcb = 0;
    return S_FALSE;
}
static HRESULT WINAPI bad_stm_write(IStream *s, const void *pv, ULONG cb, ULONG *pcb) { (void)s; (void)pv; (void)cb; (void)pcb; return E_NOTIMPL; }
static HRESULT WINAPI bad_stm_seek(IStream *s, LARGE_INTEGER m, DWORD orig, ULARGE_INTEGER *np)
{
    (void)s; (void)m; (void)orig; (void)np;
    g_bad_seek_calls++;
    return E_NOTIMPL; /* fails initial Seek; DetectOutboundCodePageInIStream must NOT call Seek a second time */
}
static HRESULT WINAPI bad_stm_setsize(IStream *s, ULARGE_INTEGER sz) { (void)s; (void)sz; return E_NOTIMPL; }
static HRESULT WINAPI bad_stm_copyto(IStream *s, IStream *d, ULARGE_INTEGER cb, ULARGE_INTEGER *r, ULARGE_INTEGER *w) { (void)s;(void)d;(void)cb;(void)r;(void)w; return E_NOTIMPL; }
static HRESULT WINAPI bad_stm_commit(IStream *s, DWORD f) { (void)s; (void)f; return E_NOTIMPL; }
static HRESULT WINAPI bad_stm_revert(IStream *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI bad_stm_lock(IStream *s, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD l) { (void)s;(void)o;(void)c;(void)l; return E_NOTIMPL; }
static HRESULT WINAPI bad_stm_unlock(IStream *s, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD l) { (void)s;(void)o;(void)c;(void)l; return E_NOTIMPL; }
static HRESULT WINAPI bad_stm_stat(IStream *s, STATSTG *st, DWORD f) { (void)s; (void)st; (void)f; return E_NOTIMPL; }
static HRESULT WINAPI bad_stm_clone(IStream *s, IStream **o) { (void)s; (void)o; return E_NOTIMPL; }
static const IStreamVtbl g_bad_stm_vtbl = {
    bad_stm_qi, bad_stm_ar, bad_stm_rl, bad_stm_read, bad_stm_write, bad_stm_seek,
    bad_stm_setsize, bad_stm_copyto, bad_stm_commit, bad_stm_revert, bad_stm_lock,
    bad_stm_unlock, bad_stm_stat, bad_stm_clone
};
static IStream g_bad_stm = { (IStreamVtbl *)&g_bad_stm_vtbl };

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

typedef struct DummyHandlerVtbl {
    HRESULT (WINAPI *QueryInterface)(IUnknown *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IUnknown *);
    ULONG   (WINAPI *Release)(IUnknown *);
    HRESULT (WINAPI *Invoke)(IUnknown *, IUnknown *, IUnknown *);
} DummyHandlerVtbl;
static LONG g_dummy_refs = 1;
static HRESULT WINAPI dummy_qi(IUnknown *u, REFIID r, void **o) { (void)r; *o = u; InterlockedIncrement(&g_dummy_refs); return S_OK; }
static ULONG WINAPI dummy_ar(IUnknown *u) { (void)u; return (ULONG)InterlockedIncrement(&g_dummy_refs); }
static ULONG WINAPI dummy_rl(IUnknown *u) { (void)u; return (ULONG)InterlockedDecrement(&g_dummy_refs); }
static HRESULT WINAPI dummy_inv(IUnknown *u, IUnknown *s, IUnknown *a) { (void)u; (void)s; (void)a; return S_OK; }
static const DummyHandlerVtbl g_dummy_vtbl = { dummy_qi, dummy_ar, dummy_rl, dummy_inv };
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

        /* Extra Releases must never free the global GameBar singleton */
        CHECK(IUnknown_Release(af) == 1, "extra Release #1 != 1");
        CHECK(IUnknown_Release(af) == 1, "extra Release #2 != 1");
        IUnknown *af3 = NULL;
        CHECK(pRoGetAF(hstr, &IID_IActivationFactory_t, (void **)&af3) == S_OK && af3 == af, "singleton UAF after extra Release");
        if (af3) IUnknown_Release(af3);
    }

    pWinDelStr(hstr);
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
typedef struct IOpcRelationship_t IOpcRelationship_t;
typedef struct IOpcRelationshipSet_t IOpcRelationshipSet_t;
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
    HRESULT (WINAPI *GetRelationshipSet)(IOpcPackage_t *, IOpcRelationshipSet_t **);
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
    HRESULT (WINAPI *GetRelationshipSet)(IOpcPart_t *, IOpcRelationshipSet_t **);
    HRESULT (WINAPI *GetContentStream)(IOpcPart_t *, IStream **);
    HRESULT (WINAPI *GetName)(IOpcPart_t *, IOpcPartUri_t **);
    HRESULT (WINAPI *GetContentType)(IOpcPart_t *, LPWSTR *);
    HRESULT (WINAPI *GetCompressionOptions)(IOpcPart_t *, int *);
} IOpcPartVtbl_t;
struct IOpcPart_t { const IOpcPartVtbl_t *lpVtbl; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(IOpcRelationshipSet_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IOpcRelationshipSet_t *);
    ULONG   (WINAPI *Release)(IOpcRelationshipSet_t *);
    HRESULT (WINAPI *GetRelationship)(IOpcRelationshipSet_t *, LPCWSTR, IOpcRelationship_t **);
    HRESULT (WINAPI *CreateRelationship)(IOpcRelationshipSet_t *, LPCWSTR, LPCWSTR, IUri *, DWORD, IOpcRelationship_t **);
    HRESULT (WINAPI *DeleteRelationship)(IOpcRelationshipSet_t *, LPCWSTR);
    HRESULT (WINAPI *RelationshipExists)(IOpcRelationshipSet_t *, LPCWSTR, BOOL *);
    HRESULT (WINAPI *GetEnumerator)(IOpcRelationshipSet_t *, void **);
    HRESULT (WINAPI *GetEnumeratorForType)(IOpcRelationshipSet_t *, LPCWSTR, void **);
    HRESULT (WINAPI *GetRelationshipsContentStream)(IOpcRelationshipSet_t *, IStream **);
} IOpcRelationshipSetVtbl_t;
struct IOpcRelationshipSet_t { const IOpcRelationshipSetVtbl_t *lpVtbl; };

static uint32_t test_crc32(const uint8_t *p, size_t n)
{
    uint32_t c = 0xFFFFFFFFu;
    for (size_t i = 0; i < n; i++) {
        c ^= p[i];
        for (int b = 0; b < 8; b++) c = (c >> 1) ^ (0xEDB88320u & (uint32_t)-(int32_t)(c & 1));
    }
    return ~c;
}
static void wr16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }
static void wr32(uint8_t *p, uint32_t v) { wr16(p, (uint16_t)v); wr16(p + 2, (uint16_t)(v >> 16)); }

static IStream *build_stored_zip(const char **names, const uint8_t **datas, const size_t *lens,
                                 const uint32_t *override_uncomp, int count)
{
    uint8_t buf[8192];
    size_t pos = 0;
    uint32_t lfh_offs[8];
    uint32_t crcs[8];

    for (int i = 0; i < count; i++) {
        size_t nl = strlen(names[i]);
        uint32_t crc = test_crc32(datas[i], lens[i]);
        uint32_t uncomp = override_uncomp ? override_uncomp[i] : (uint32_t)lens[i];
        lfh_offs[i] = (uint32_t)pos;
        crcs[i] = crc;
        wr32(buf + pos, 0x04034B50u); pos += 4;
        wr16(buf + pos, 20); pos += 2;
        wr16(buf + pos, 0); pos += 2;
        wr16(buf + pos, override_uncomp ? 8 : 0); pos += 2;
        wr32(buf + pos, 0); pos += 4;
        wr32(buf + pos, crc); pos += 4;
        wr32(buf + pos, (uint32_t)lens[i]); pos += 4;
        wr32(buf + pos, uncomp); pos += 4;
        wr16(buf + pos, (uint16_t)nl); pos += 2;
        wr16(buf + pos, 0); pos += 2;
        memcpy(buf + pos, names[i], nl); pos += nl;
        memcpy(buf + pos, datas[i], lens[i]); pos += lens[i];
    }
    uint32_t cd_off = (uint32_t)pos;
    for (int i = 0; i < count; i++) {
        size_t nl = strlen(names[i]);
        uint32_t uncomp = override_uncomp ? override_uncomp[i] : (uint32_t)lens[i];
        wr32(buf + pos, 0x02014B50u); pos += 4;
        wr16(buf + pos, 20); pos += 2;
        wr16(buf + pos, 20); pos += 2;
        wr16(buf + pos, 0); pos += 2;
        wr16(buf + pos, override_uncomp ? 8 : 0); pos += 2;
        wr32(buf + pos, 0); pos += 4;
        wr32(buf + pos, crcs[i]); pos += 4;
        wr32(buf + pos, (uint32_t)lens[i]); pos += 4;
        wr32(buf + pos, uncomp); pos += 4;
        wr16(buf + pos, (uint16_t)nl); pos += 2;
        memset(buf + pos, 0, 12); pos += 12;
        wr32(buf + pos, lfh_offs[i]); pos += 4;
        memcpy(buf + pos, names[i], nl); pos += nl;
    }
    uint32_t cd_sz = (uint32_t)pos - cd_off;
    wr32(buf + pos, 0x06054B50u); pos += 4;
    wr32(buf + pos, 0); pos += 4;
    wr16(buf + pos, (uint16_t)count); pos += 2;
    wr16(buf + pos, (uint16_t)count); pos += 2;
    wr32(buf + pos, cd_sz); pos += 4;
    wr32(buf + pos, cd_off); pos += 4;
    wr16(buf + pos, 0); pos += 2;

    IStream *st = NULL;
    CreateStreamOnHGlobal(NULL, TRUE, &st);
    IStream_Write(st, buf, (ULONG)pos, NULL);
    LARGE_INTEGER z = { 0 };
    IStream_Seek(st, z, STREAM_SEEK_SET, NULL);
    return st;
}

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
    IOpcPartUri_t *pu = NULL, *pu_empty = NULL;
    hr = fac->lpVtbl->CreatePartUri(fac, L"/a/b/../c.xml", &pu);
    CHECK(hr == S_OK && pu != NULL, "CreatePartUri hr=%#lx", hr);
    hr = fac->lpVtbl->CreatePartUri(fac, L"/empty.bin", &pu_empty);
    CHECK(hr == S_OK && pu_empty != NULL, "CreatePartUri(empty) hr=%#lx", hr);
    if (pu) {
        BSTR raw = NULL;
        hr = IUri_GetRawUri((IUri *)pu, &raw);
        CHECK(hr == S_OK && raw && wcscmp(raw, L"/a/c.xml") == 0, "normalized part uri mismatch");
        if (raw) SysFreeString(raw);
    }

    /* Package ZIP32 round-trip: compressed non-empty part + 0-byte compressed part + PartContentStream bounds */
    IOpcPackage_t *pkg = NULL;
    hr = fac->lpVtbl->CreatePackage(fac, &pkg);
    CHECK(hr == S_OK && pkg != NULL, "CreatePackage hr=%#lx", hr);
    if (pkg && pu && pu_empty) {
        IOpcPartSet_t *ps = NULL;
        hr = pkg->lpVtbl->GetPartSet(pkg, &ps);
        CHECK(hr == S_OK && ps != NULL, "GetPartSet hr=%#lx", hr);
        if (ps) {
            IOpcPart_t *part = NULL, *epart = NULL;
            hr = ps->lpVtbl->CreatePart(ps, pu, L"application/xml", 1 /* MAXIMUM */, &part);
            CHECK(hr == S_OK && part != NULL, "CreatePart hr=%#lx", hr);
            hr = ps->lpVtbl->CreatePart(ps, pu_empty, L"application/octet-stream", 0 /* NORMAL */, &epart);
            CHECK(hr == S_OK && epart != NULL, "CreatePart(empty) hr=%#lx", hr);
            if (part) {
                IStream *st = NULL;
                hr = part->lpVtbl->GetContentStream(part, &st);
                CHECK(hr == S_OK && st != NULL, "GetContentStream hr=%#lx", hr);
                if (st) {
                    /* Uncapped PartContentStream (0cfae4378): >256 MiB SetSize/Write/Read succeed, genuine overflow fails cleanly */
                    ULARGE_INTEGER huge_sz;
                    huge_sz.QuadPart = 300ULL * 1024ULL * 1024ULL;
                    CHECK(IStream_SetSize(st, huge_sz) == S_OK, "SetSize(300MB) should succeed uncapped");
                    LARGE_INTEGER big_pos;
                    big_pos.QuadPart = 256LL * 1024LL * 1024LL;
                    CHECK(IStream_Seek(st, big_pos, STREAM_SEEK_SET, NULL) == S_OK, "Seek(256MB) failed");
                    ULONG nw = 0, nr = 0;
                    char rd[8] = { 0 };
                    CHECK(IStream_Write(st, "overflow", 8, &nw) == S_OK && nw == 8, "Write past 256MB failed");
                    CHECK(IStream_Seek(st, big_pos, STREAM_SEEK_SET, NULL) == S_OK, "Seek(256MB) for read failed");
                    CHECK(IStream_Read(st, rd, 8, &nr) == S_OK && nr == 8 && memcmp(rd, "overflow", 8) == 0, "Read past 256MB failed");
                    LARGE_INTEGER ovf;
                    ovf.QuadPart = INT64_MAX;
                    CHECK(IStream_Seek(st, ovf, STREAM_SEEK_CUR, NULL) == STG_E_INVALIDFUNCTION, "Seek overflow should fail");
                    ULARGE_INTEGER max_sz;
                    max_sz.QuadPart = UINT64_MAX;
                    CHECK(IStream_SetSize(st, max_sz) == E_OUTOFMEMORY, "SetSize(UINT64_MAX) should return E_OUTOFMEMORY");
                    LARGE_INTEGER max_pos;
                    max_pos.QuadPart = INT64_MAX - 4;
                    CHECK(IStream_Seek(st, max_pos, STREAM_SEEK_SET, NULL) == S_OK, "Seek(INT64_MAX-4) failed");
                    CHECK(IStream_Write(st, "overflow", 8, NULL) == E_OUTOFMEMORY, "Write at INT64_MAX-4 should return E_OUTOFMEMORY");
                    ULARGE_INTEGER zero_sz;
                    zero_sz.QuadPart = 0;
                    CHECK(IStream_SetSize(st, zero_sz) == S_OK, "SetSize(0) shrink failed");
                    LARGE_INTEGER zero = { 0 };
                    CHECK(IStream_Seek(st, zero, STREAM_SEEK_SET, NULL) == S_OK, "Seek(0) failed");

                    const char payload[] = "<root>Titania OPC 1433</root>";
                    hr = IStream_Write(st, payload, (ULONG)strlen(payload), NULL);
                    CHECK(hr == S_OK, "Write part hr=%#lx", hr);
                    IStream_Release(st);
                }
                part->lpVtbl->Release(part);
            }
            if (epart) epart->lpVtbl->Release(epart);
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
            CHECK(hr == S_OK && pkg2 != NULL, "ReadPackageFromStream(with 0-byte compressed part) hr=%#lx", hr);
            if (pkg2) {
                IOpcPartSet_t *ps2 = NULL;
                pkg2->lpVtbl->GetPartSet(pkg2, &ps2);
                if (ps2) {
                    IOpcPart_t *p2 = NULL, *ep2 = NULL;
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
                    hr = ps2->lpVtbl->GetPart(ps2, pu_empty, &ep2);
                    CHECK(hr == S_OK && ep2 != NULL, "0-byte compressed part missing after read hr=%#lx", hr);
                    if (ep2) {
                        IStream *est = NULL;
                        ep2->lpVtbl->GetContentStream(ep2, &est);
                        if (est) {
                            STATSTG stg;
                            CHECK(IStream_Stat(est, &stg, 0) == S_OK && stg.cbSize.QuadPart == 0, "0-byte part size != 0");
                            IStream_Release(est);
                        }
                        ep2->lpVtbl->Release(ep2);
                    }
                    ps2->lpVtbl->Release(ps2);
                }
                pkg2->lpVtbl->Release(pkg2);
            }
            IStream_Release(zip);
        }
        pkg->lpVtbl->Release(pkg);
    }

    /* Multi-entry cumulative ZIP bomb (>256 MB uncompressed) must be rejected cleanly */
    {
        const char *bnames[4] = { "[Content_Types].xml", "b1.bin", "b2.bin", "b3.bin" };
        const uint8_t dummy[2] = { 0x03, 0x00 }; /* raw deflate of 0 bytes */
        const uint8_t *bdatas[4] = { dummy, dummy, dummy, dummy };
        const size_t blens[4] = { 2, 2, 2, 2 };
        const uint32_t buncomp[4] = { 100u*1024u*1024u, 100u*1024u*1024u, 100u*1024u*1024u, 100u*1024u*1024u };
        IStream *bomb = build_stored_zip(bnames, bdatas, blens, buncomp, 4);
        IOpcPackage_t *bpkg = NULL;
        hr = fac->lpVtbl->ReadPackageFromStream(fac, bomb, 1 /* OPC_VALIDATE_ON_LOAD */, &bpkg);
        CHECK(hr == (HRESULT)0x80511002 && bpkg == NULL, "ZIP bomb hr=%#lx (expected OPC_E_ZIP_CORRUPTED_ARCHIVE)", hr);
        IStream_Release(bomb);
    }

    /* Over-reporting guest IStream must fail cleanly with E_FAIL */
    {
        g_bad_read_mode = 0;
        IOpcPackage_t *bpkg = NULL;
        hr = fac->lpVtbl->ReadPackageFromStream(fac, &g_bad_stm, 1 /* OPC_VALIDATE_ON_LOAD */, &bpkg);
        CHECK(hr == E_FAIL && bpkg == NULL, "over-reporting stream hr=%#lx", hr);
    }

    /* XML comments + quoted attribute values with embedded key= in [Content_Types].xml and _rels/.rels */
    {
        const char *ct_xml =
            "<?xml version=\"1.0\" encoding=\"utf-8\"?>"
            "<Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\">"
            "<!-- <Override PartName=\"/a.txt\" ContentType=\"wrong/from-comment\"/> -->"
            "<Override PartName=\"/a.txt\" ContentType=\"text/plain; PartName=&quot;trap&quot;\"/>"
            "<Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/>"
            "</Types>";
        const char *rels_xml =
            "<?xml version=\"1.0\" encoding=\"utf-8\"?>"
            "<Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">"
            "<!-- <Relationship Id=\"rGhost\" Type=\"t\" Target=\"a.txt\"/> -->"
            "<Relationship Id=\"rReal\" Type=\"http://example/type?Target=fake\" Target=\"a.txt\"/>"
            "</Relationships>";
        const char *body = "hello";
        const char *names[3] = { "[Content_Types].xml", "_rels/.rels", "a.txt" };
        const uint8_t *datas[3] = { (const uint8_t *)ct_xml, (const uint8_t *)rels_xml, (const uint8_t *)body };
        const size_t lens[3] = { strlen(ct_xml), strlen(rels_xml), strlen(body) };
        IStream *xzip = build_stored_zip(names, datas, lens, NULL, 3);
        IOpcPackage_t *xpkg = NULL;
        hr = fac->lpVtbl->ReadPackageFromStream(fac, xzip, 0, &xpkg);
        CHECK(hr == S_OK && xpkg != NULL, "XML comment/quote package hr=%#lx", hr);
        if (xpkg) {
            IOpcPartUri_t *ua = NULL;
            fac->lpVtbl->CreatePartUri(fac, L"/a.txt", &ua);
            IOpcPartSet_t *xps = NULL;
            xpkg->lpVtbl->GetPartSet(xpkg, &xps);
            if (xps && ua) {
                IOpcPart_t *pa = NULL;
                if (xps->lpVtbl->GetPart(xps, ua, &pa) == S_OK && pa) {
                    LPWSTR ct = NULL;
                    pa->lpVtbl->GetContentType(pa, &ct);
                    CHECK(ct && wcscmp(ct, L"text/plain; PartName=\"trap\"") == 0, "XML quoted attr ct mismatch");
                    CoTaskMemFree(ct);
                    pa->lpVtbl->Release(pa);
                } else {
                    CHECK(0, "GetPart(/a.txt) failed");
                }
            }
            if (xps) xps->lpVtbl->Release(xps);
            if (ua) IUri_Release((IUri *)ua);

            IOpcRelationshipSet_t *xrs = NULL;
            xpkg->lpVtbl->GetRelationshipSet(xpkg, &xrs);
            if (xrs) {
                BOOL ex_ghost = TRUE, ex_real = FALSE;
                CHECK(xrs->lpVtbl->RelationshipExists(xrs, L"rGhost", &ex_ghost) == S_OK && !ex_ghost, "commented rel should not exist");
                CHECK(xrs->lpVtbl->RelationshipExists(xrs, L"rReal", &ex_real) == S_OK && ex_real, "real rel missing");
                xrs->lpVtbl->Release(xrs);
            }
            xpkg->lpVtbl->Release(xpkg);
        }
        IStream_Release(xzip);
    }

    /* Stray '/' and truncated tag inside [Content_Types].xml must never infinite-loop */
    {
        const char *bad_xml =
            "<Types / ><Default / Extension=\"bin\" ContentType=\"application/octet-stream\"/>"
            "<Types /";
        const char *body = "ok";
        const char *names[2] = { "[Content_Types].xml", "d.bin" };
        const uint8_t *datas[2] = { (const uint8_t *)bad_xml, (const uint8_t *)body };
        const size_t lens[2] = { strlen(bad_xml), strlen(body) };
        IStream *szip = build_stored_zip(names, datas, lens, NULL, 2);
        IOpcPackage_t *spkg = NULL;
        hr = fac->lpVtbl->ReadPackageFromStream(fac, szip, 0, &spkg);
        CHECK(hr == S_OK && spkg != NULL, "stray-slash XML package hr=%#lx", hr);
        if (spkg) {
            IOpcPartUri_t *ub = NULL;
            fac->lpVtbl->CreatePartUri(fac, L"/d.bin", &ub);
            IOpcPartSet_t *sps = NULL;
            spkg->lpVtbl->GetPartSet(spkg, &sps);
            if (sps && ub) {
                IOpcPart_t *pb = NULL;
                if (sps->lpVtbl->GetPart(sps, ub, &pb) == S_OK && pb) {
                    LPWSTR ct = NULL;
                    pb->lpVtbl->GetContentType(pb, &ct);
                    CHECK(ct && wcscmp(ct, L"application/octet-stream") == 0, "stray-slash ct mismatch");
                    CoTaskMemFree(ct);
                    pb->lpVtbl->Release(pb);
                } else {
                    CHECK(0, "GetPart(/d.bin) failed");
                }
            }
            if (sps) sps->lpVtbl->Release(sps);
            if (ub) IUri_Release((IUri *)ub);
            spkg->lpVtbl->Release(spkg);
        }
        IStream_Release(szip);
    }

    if (pu) IUri_Release((IUri *)pu);
    if (pu_empty) IUri_Release((IUri *)pu_empty);
    fac->lpVtbl->Release(fac);
    FreeLibrary(mod);
}

/* ---- 4. mlang.dll ---- */
static const GUID CLSID_CMultiLanguage_t = { 0x275C23E2, 0x3747, 0x11D0, { 0x9F,0xEA,0x00,0xAA,0x00,0x3F,0x86,0x46 } };
static const GUID IID_IMultiLanguage2_t  = { 0xDCCFC164, 0x2B38, 0x11D2, { 0xB7,0xEC,0x00,0xC0,0x4F,0x8F,0x5D,0x9A } };
static const GUID IID_IMultiLanguage3_t  = { 0x4E5868AB, 0xB157, 0x4623, { 0x9A,0xCC,0x6A,0x1D,0x9C,0xAE,0xBE,0x04 } };
static const GUID IID_IMLangFontLink_t   = { 0x359F3441, 0xBD4A, 0x11D0, { 0xB1,0x88,0x00,0xAA,0x00,0x38,0xC9,0x69 } };
static const GUID IID_IMLangFontLink2_t  = { 0xDCCFC162, 0x2B38, 0x11D2, { 0xB7,0xEC,0x00,0xC0,0x4F,0x8F,0x5D,0x9A } };

typedef struct IEnumCodePage_t IEnumCodePage_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IEnumCodePage_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IEnumCodePage_t *);
    ULONG   (WINAPI *Release)(IEnumCodePage_t *);
    HRESULT (WINAPI *Clone)(IEnumCodePage_t *, IEnumCodePage_t **);
    HRESULT (WINAPI *Next)(IEnumCodePage_t *, ULONG, void *, ULONG *);
    HRESULT (WINAPI *Reset)(IEnumCodePage_t *);
    HRESULT (WINAPI *Skip)(IEnumCodePage_t *, ULONG);
} IEnumCodePageVtbl_t;
struct IEnumCodePage_t { const IEnumCodePageVtbl_t *lpVtbl; };

typedef struct IMLangFontLink_t IMLangFontLink_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IMLangFontLink_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IMLangFontLink_t *);
    ULONG   (WINAPI *Release)(IMLangFontLink_t *);
    HRESULT (WINAPI *GetCharCodePages)(IMLangFontLink_t *, WCHAR, DWORD *);
    HRESULT (WINAPI *GetStrCodePages)(IMLangFontLink_t *, LPCWSTR, LONG, DWORD, DWORD *, LONG *);
    HRESULT (WINAPI *CodePageToCodePages)(IMLangFontLink_t *, UINT, DWORD *);
    HRESULT (WINAPI *CodePagesToCodePage)(IMLangFontLink_t *, DWORD, UINT, UINT *);
    HRESULT (WINAPI *GetFontCodePages)(IMLangFontLink_t *, HDC, HFONT, DWORD *);
    HRESULT (WINAPI *MapFont)(IMLangFontLink_t *, HDC, DWORD, HFONT, HFONT *);
    HRESULT (WINAPI *ReleaseFont)(IMLangFontLink_t *, HFONT);
    HRESULT (WINAPI *ResetFontMapping)(IMLangFontLink_t *);
} IMLangFontLinkVtbl_t;
struct IMLangFontLink_t { const IMLangFontLinkVtbl_t *lpVtbl; };

typedef struct IMultiLanguage3_t IMultiLanguage3_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IMultiLanguage3_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IMultiLanguage3_t *);
    ULONG   (WINAPI *Release)(IMultiLanguage3_t *);
    HRESULT (WINAPI *GetNumberOfCodePageInfo)(IMultiLanguage3_t *, UINT *);
    HRESULT (WINAPI *GetCodePageInfo)(IMultiLanguage3_t *, UINT, WORD, void *);
    HRESULT (WINAPI *GetFamilyCodePage)(IMultiLanguage3_t *, UINT, UINT *);
    HRESULT (WINAPI *EnumCodePages)(IMultiLanguage3_t *, DWORD, WORD, IEnumCodePage_t **);
    HRESULT (WINAPI *GetCharsetInfo)(IMultiLanguage3_t *, BSTR, void *);
    HRESULT (WINAPI *IsConvertible)(IMultiLanguage3_t *, DWORD, DWORD);
    HRESULT (WINAPI *ConvertString)(IMultiLanguage3_t *, DWORD *, DWORD, DWORD, BYTE *, UINT *, BYTE *, UINT *);
    HRESULT (WINAPI *ConvertStringToUnicode)(IMultiLanguage3_t *, DWORD *, DWORD, char *, UINT *, WCHAR *, UINT *);
    HRESULT (WINAPI *ConvertStringFromUnicode)(IMultiLanguage3_t *, DWORD *, DWORD, WCHAR *, UINT *, char *, UINT *);
    HRESULT (WINAPI *ConvertStringReset)(IMultiLanguage3_t *);
    HRESULT (WINAPI *GetRfc1766FromLcid)(IMultiLanguage3_t *, LCID, BSTR *);
    HRESULT (WINAPI *GetLcidFromRfc1766)(IMultiLanguage3_t *, LCID *, BSTR);
    HRESULT (WINAPI *EnumRfc1766)(IMultiLanguage3_t *, WORD, void **);
    HRESULT (WINAPI *GetRfc1766Info)(IMultiLanguage3_t *, LCID, WORD, void *);
    HRESULT (WINAPI *CreateConvertCharset)(IMultiLanguage3_t *, UINT, UINT, DWORD, void **);
    HRESULT (WINAPI *ConvertStringInIStream)(IMultiLanguage3_t *, DWORD *, DWORD, WCHAR *, DWORD, DWORD, IStream *, IStream *);
    HRESULT (WINAPI *ConvertStringToUnicodeEx)(IMultiLanguage3_t *, DWORD *, DWORD, char *, UINT *, WCHAR *, UINT *, DWORD, WCHAR *);
    HRESULT (WINAPI *ConvertStringFromUnicodeEx)(IMultiLanguage3_t *, DWORD *, DWORD, WCHAR *, UINT *, char *, UINT *, DWORD, WCHAR *);
    HRESULT (WINAPI *DetectCodepageInIStream)(IMultiLanguage3_t *, DWORD, DWORD, IStream *, void *, int *);
    HRESULT (WINAPI *DetectInputCodepage)(IMultiLanguage3_t *, DWORD, DWORD, char *, int *, void *, int *);
    HRESULT (WINAPI *ValidateCodePage)(IMultiLanguage3_t *, UINT, HWND);
    HRESULT (WINAPI *GetCodePageDescription)(IMultiLanguage3_t *, UINT, LCID, LPWSTR, int);
    HRESULT (WINAPI *IsCodePageInstallable)(IMultiLanguage3_t *, UINT);
    HRESULT (WINAPI *SetMimeDBSource)(IMultiLanguage3_t *, DWORD);
    HRESULT (WINAPI *GetNumberOfScripts)(IMultiLanguage3_t *, UINT *);
    HRESULT (WINAPI *EnumScripts)(IMultiLanguage3_t *, DWORD, WORD, void **);
    HRESULT (WINAPI *ValidateCodePageEx)(IMultiLanguage3_t *, UINT, HWND, DWORD);
    HRESULT (WINAPI *DetectOutboundCodePage)(IMultiLanguage3_t *, DWORD, LPCWSTR, UINT, UINT *, UINT, UINT *, UINT *, WCHAR *);
    HRESULT (WINAPI *DetectOutboundCodePageInIStream)(IMultiLanguage3_t *, DWORD, IStream *, UINT *, UINT, UINT *, UINT *, WCHAR *);
} IMultiLanguage3Vtbl_t;
struct IMultiLanguage3_t { const IMultiLanguage3Vtbl_t *lpVtbl; };

static void test_mlang(void)
{
    HMODULE mod = LoadLibraryA("mlang.dll");
    CHECK(mod != NULL, "LoadLibrary(mlang.dll) failed (%lu)", GetLastError());
    if (!mod) return;

    HRESULT (WINAPI *pLcidToRfcA)(LCID, LPSTR, INT) = (void *)GetProcAddress(mod, "LcidToRfc1766A");
    HRESULT (WINAPI *pRfcToLcidA)(LCID *, LPCSTR) = (void *)GetProcAddress(mod, "Rfc1766ToLcidA");
    HRESULT (WINAPI *pOrd120)(LCID, LPSTR, INT) = (void *)GetProcAddress(mod, MAKEINTRESOURCEA(120));
    HRESULT (WINAPI *pConvStr)(DWORD *, DWORD, DWORD, LPCSTR, INT *, LPSTR, INT *) = (void *)GetProcAddress(mod, "ConvertINetString");
    HRESULT (WINAPI *pU2MB)(DWORD *, DWORD, LPCWSTR, INT *, LPSTR, INT *) = (void *)GetProcAddress(mod, "ConvertINetUnicodeToMultiByte");
    HRESULT (WINAPI *pMB2U)(DWORD *, DWORD, LPCSTR, INT *, LPWSTR, INT *) = (void *)GetProcAddress(mod, "ConvertINetMultiByteToUnicode");
    HRESULT (WINAPI *pGetGFL)(IMLangFontLink_t **) = (void *)GetProcAddress(mod, "GetGlobalFontLinkObject");
    CHECK(pLcidToRfcA && pRfcToLcidA && pOrd120 == pLcidToRfcA && pConvStr && pU2MB && pMB2U && pGetGFL, "mlang exports/ordinals missing");
    if (!pLcidToRfcA || !pRfcToLcidA || !pConvStr || !pU2MB || !pMB2U || !pGetGFL) { FreeLibrary(mod); return; }

    char rfc[16] = { 0 };
    CHECK(pLcidToRfcA(0x0409, rfc, sizeof(rfc)) == S_OK && strcmp(rfc, "en-us") == 0, "LcidToRfc1766A(0x409)='%s'", rfc);
    LCID lcid = 0;
    CHECK(pRfcToLcidA(&lcid, "de-AT") == S_OK && lcid == 0x0C07, "Rfc1766ToLcidA(de-AT)=%#lx", lcid);
    CHECK(pRfcToLcidA(&lcid, "e-") == E_FAIL, "Rfc1766ToLcidA('e-') should fail");

    /* ConvertINetString with CP 1200 uses BYTE counts in both directions! */
    {
        char out16[16] = { 0 };
        int slen = 4, dlen = (int)sizeof(out16);
        HRESULT hr = pConvStr(NULL, 1252, 1200, "Test", &slen, out16, &dlen);
        CHECK(hr == S_OK && slen == 4 && dlen == 8, "ConvertINetString(1252->1200) hr=%#lx slen=%d dlen=%d", hr, slen, dlen);
        const WCHAR expW[4] = { 'T', 'e', 's', 't' };
        CHECK(memcmp(out16, expW, 8) == 0, "ConvertINetString(1252->1200) bytes mismatch");

        /* Too-small byte buffer (4 bytes for 4 chars = 8 bytes needed) must fail */
        int slen2 = 4, dlen2 = 4;
        hr = pConvStr(NULL, 1252, 1200, "Test", &slen2, out16, &dlen2);
        CHECK(hr == E_FAIL && dlen2 == 0, "ConvertINetString(1252->1200) short dst hr=%#lx dlen=%d", hr, dlen2);

        /* Reverse direction: 1200 -> 1252 with byte count = 8 -> 4 bytes "Test" */
        char out8[16] = { 0 };
        int slen3 = 8, dlen3 = (int)sizeof(out8);
        hr = pConvStr(NULL, 1200, 1252, (const char *)expW, &slen3, out8, &dlen3);
        CHECK(hr == S_OK && slen3 == 8 && dlen3 == 4 && memcmp(out8, "Test", 4) == 0,
              "ConvertINetString(1200->1252) hr=%#lx slen=%d dlen=%d", hr, slen3, dlen3);

        /* Unaligned NUL-terminated UTF-16LE (slen=-1) via ConvertINetString(1200->1252) */
        char unaligned[16] = { 0 };
        memcpy(unaligned + 1, L"Hi", 6); /* starts at odd address +1 */
        int slen4 = -1, dlen4 = (int)sizeof(out8);
        hr = pConvStr(NULL, 1200, 1252, unaligned + 1, &slen4, out8, &dlen4);
        CHECK(hr == S_OK && slen4 == 4 && dlen4 == 2 && memcmp(out8, "Hi", 2) == 0,
              "ConvertINetString(unaligned 1200->1252) hr=%#lx slen=%d dlen=%d", hr, slen4, dlen4);
    }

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

    /* Read-only page to verify unwritable out-pointer probing returns E_POINTER cleanly */
    void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(ro != NULL, "VirtualAlloc(PAGE_READONLY) failed");

    /* GetGlobalFontLinkObject singleton + strict QI + extra Release protection */
    IMLangFontLink_t *gfl = NULL;
    hr = pGetGFL(&gfl);
    CHECK(hr == S_OK && gfl != NULL, "GetGlobalFontLinkObject hr=%#lx", hr);
    if (gfl) {
        IUnknown *u = NULL;
        CHECK(gfl->lpVtbl->QueryInterface(gfl, &IID_IMLangFontLink_t, (void **)&u) == S_OK && (void *)u == (void *)gfl, "GFL QI FontLink1");
        if (u) IUnknown_Release(u);
        u = NULL;
        CHECK(gfl->lpVtbl->QueryInterface(gfl, &IID_IMLangFontLink2_t, (void **)&u) == E_NOINTERFACE, "GFL QI FontLink2 must fail");
        if (ro) {
            CHECK(gfl->lpVtbl->GetStrCodePages(gfl, L"abc", 3, 0, (DWORD *)ro, NULL) == E_POINTER,
                  "GetStrCodePages unwritable out != E_POINTER");
            CHECK(gfl->lpVtbl->GetFontCodePages(gfl, NULL, NULL, (DWORD *)ro) == E_POINTER,
                  "GetFontCodePages unwritable out != E_POINTER");
        }
        ULONG r = gfl->lpVtbl->Release(gfl);
        CHECK(r == 1, "GFL Release=%lu != 1", r);
        /* Extra Releases must never UAF the singleton */
        CHECK(gfl->lpVtbl->Release(gfl) == 1, "GFL extra Release #1 != 1");
        CHECK(gfl->lpVtbl->Release(gfl) == 1, "GFL extra Release #2 != 1");
        IMLangFontLink_t *gfl2 = NULL;
        CHECK(pGetGFL(&gfl2) == S_OK && gfl2 == gfl, "GFL UAF after extra Release");
        if (gfl2) gfl2->lpVtbl->Release(gfl2);
    }

    /* IMultiLanguage3: IEnumCodePage::Skip(0xFFFFFFFF), unwritable out-ptrs, and bad guest IStream */
    IMultiLanguage3_t *ml3 = NULL;
    hr = CoCreateInstance(&CLSID_CMultiLanguage_t, NULL, CLSCTX_INPROC_SERVER, &IID_IMultiLanguage3_t, (void **)&ml3);
    CHECK(hr == S_OK && ml3 != NULL, "CoCreateInstance(CMultiLanguage/IML3) hr=%#lx", hr);
    if (ml3) {
        IEnumCodePage_t *ecp = NULL;
        hr = ml3->lpVtbl->EnumCodePages(ml3, 0, 0, &ecp);
        CHECK(hr == S_OK && ecp != NULL, "EnumCodePages hr=%#lx", hr);
        if (ecp) {
            BYTE dummy_info[600];
            ULONG fetched = 99;
            CHECK(ecp->lpVtbl->Skip(ecp, 1) == S_OK, "Skip(1) failed");
            CHECK(ecp->lpVtbl->Skip(ecp, 0xFFFFFFFFu) == S_FALSE, "Skip(0xFFFFFFFF) must return S_FALSE without wrap");
            CHECK(ecp->lpVtbl->Next(ecp, 1, dummy_info, &fetched) == S_FALSE && fetched == 0, "Next after huge Skip must be at end");
            ecp->lpVtbl->Release(ecp);
        }

        if (ro) {
            int sc = 1;
            UINT det_n = 1;
            CHECK(ml3->lpVtbl->GetCodePageDescription(ml3, 1252, 0x0409, (LPWSTR)ro, 32) == E_POINTER,
                  "GetCodePageDescription unwritable != E_POINTER");
            CHECK(ml3->lpVtbl->DetectInputCodepage(ml3, 0, 1252, "abc", NULL, ro, &sc) == E_POINTER,
                  "DetectInputCodepage unwritable != E_POINTER");
            CHECK(ml3->lpVtbl->DetectOutboundCodePage(ml3, 0, L"abc", (UINT)-1, NULL, 0, (UINT *)ro, &det_n, NULL) == E_POINTER,
                  "DetectOutboundCodePage unwritable != E_POINTER");
            int s1 = 3, d1 = 8;
            CHECK(pConvStr(NULL, 1252, 65001, "abc", &s1, (LPSTR)ro, &d1) == E_POINTER,
                  "ConvertINetString unwritable dst != E_POINTER");
        }

        /* Over-reporting IStream -> E_FAIL; failing-Seek IStream -> Seek called only once (not restored) */
        {
            UINT det[2] = { 0 }, ndet = 2;
            g_bad_read_mode = 0;
            g_bad_seek_calls = 0;
            hr = ml3->lpVtbl->DetectOutboundCodePageInIStream(ml3, 0, &g_bad_stm, NULL, 0, det, &ndet, NULL);
            CHECK(hr == E_FAIL && g_bad_seek_calls == 1, "bad stream over-report hr=%#lx seek_calls=%d", hr, g_bad_seek_calls);

            ndet = 2;
            g_bad_read_mode = 1;
            g_bad_seek_calls = 0;
            hr = ml3->lpVtbl->DetectOutboundCodePageInIStream(ml3, 0, &g_bad_stm, NULL, 0, det, &ndet, NULL);
            CHECK(hr == S_OK && g_bad_seek_calls == 1, "failing Seek must not restore seek (hr=%#lx calls=%d)", hr, g_bad_seek_calls);
        }

        ml3->lpVtbl->Release(ml3);
    }

    if (ro) VirtualFree(ro, 0, MEM_RELEASE);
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
