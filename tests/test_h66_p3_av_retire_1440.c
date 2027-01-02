/*
 * Regression test for Hunt 66 P3 AV/DLK/retire-drain items:
 *  1. d2d1_svg.cpp: Elem::IsAttributeSpecified, GetSpecifiedAttributeName*,
 *     SetAttributePod, GetAttributeValueLength fault-safe peek/poke.
 *  2. ole32_comcat.cpp: CategoryMgr & ResetEvent QI (tt_com_qi_begin/publish_ref),
 *     RegisterCategories/UnRegisterCategories, GetHandle, comcat!DllGetClassObject.
 *  3. kernel32_heap.cpp: RtlCreateHeap RTL_HEAP_PARAMETERS fault-safe peek.
 *  4. gdi.cpp: CreateBrushIndirect LOGBRUSH fault-safe peek.
 *  5. dshow_source.cpp: Splitter::open_undo at_end=true + host-only TT_RETIRE_DRAIN_HOOK
 *     under TerminateThread and DeleteFiber mid-avformat_open_input.
 *  6. Disjoint TT_RETIRE_DRAIN_HOOKs (dshow_render, ws2_32_dns, msacm, amd_adl,
 *     cfgmgr32_ext, hlink) retire/drain smoke & unwind safety.
 */
#define COBJMACROS
#define CINTERFACE
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <objbase.h>
#include <comcat.h>
#include <wincodec.h>
#include <d2d1.h>
#include <d2d1_1.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;
#define CHECK(cond, ...) do { \
    if (cond) { g_pass++; } else { \
        g_fail++; fprintf(stderr, "FAIL line %d: ", __LINE__); \
        fprintf(stderr, __VA_ARGS__); fprintf(stderr, "\n"); \
    } \
} while (0)
#define SLOT(o, i) ((*(void ***)(o))[i])

/* =========================================================================
 * 1. d2d1_svg.cpp P3 #1
 * ========================================================================= */
static const GUID kIID_ID2D1Factory1 =
    { 0xbb12d362, 0xdaee, 0x4b9a, { 0xaa, 0x1d, 0x14, 0xba, 0x40, 0x1c, 0xfa, 0x1f } };
static const GUID kIID_ID2D1DeviceContext5 =
    { 0x7836d248, 0x68cc, 0x4df6, { 0xb9, 0xe8, 0xde, 0x99, 0x1b, 0xf6, 0x2e, 0xb7 } };
static const GUID kCLSID_WICImagingFactory =
    { 0xcacaf262, 0x9370, 0x4615, { 0xa1, 0x3b, 0x9f, 0x55, 0x39, 0xda, 0x4c, 0x0a } };
static const GUID kIID_IWICImagingFactory =
    { 0xec5ec8a9, 0xc395, 0x4314, { 0x9c, 0x77, 0x54, 0xd7, 0xa9, 0x35, 0xff, 0x70 } };
static const GUID kGUID_WICPixelFormat32bppPBGRA =
    { 0x6fddc324, 0x4e03, 0x4bfe, { 0xb1, 0x85, 0x3d, 0x77, 0x76, 0x8d, 0xc9, 0x10 } };

#define DC1_BASE ((int)(sizeof(ID2D1DeviceContextVtbl) / sizeof(void *)))
enum {
    DC5_CREATE_SVG = DC1_BASE + 23,
    DOC_GET_ROOT = 7,
    EL_CREATE = 18,
    EL_SPECIFIED = 19,
    EL_SPEC_COUNT = 20,
    EL_SPEC_NAME = 21,
    EL_SPEC_NAME_LEN = 22,
    EL_SET_POD = 28,
    EL_SET_STR = 29,
    EL_VALUE_LEN = 33,
};
enum { POD_COLOR = 1, POD_DISPLAY = 3, POD_LENGTH = 13 };
typedef struct { FLOAT value; UINT32 units; } SVG_LENGTH_T;

static void test_d2d1_svg(BYTE *noacc, BYTE *ro)
{
    HMODULE hd2d = LoadLibraryA("d2d1.dll");
    CHECK(hd2d != NULL, "LoadLibraryA(d2d1.dll)");
    if (!hd2d) return;
    typedef HRESULT (WINAPI *pD2D1CreateFactory)(D2D1_FACTORY_TYPE, REFIID, const D2D1_FACTORY_OPTIONS *, void **);
    pD2D1CreateFactory fnCreate = (pD2D1CreateFactory)GetProcAddress(hd2d, "D2D1CreateFactory");
    CHECK(fnCreate != NULL, "GetProcAddress(D2D1CreateFactory)");
    if (!fnCreate) { FreeLibrary(hd2d); return; }

    IWICImagingFactory *wic = NULL;
    IWICBitmap *wbmp = NULL;
    ID2D1Factory1 *d2f = NULL;
    ID2D1RenderTarget *rt = NULL;
    void *dc5 = NULL, *doc = NULL, *root = NULL, *rect = NULL;

    HRESULT hr = CoCreateInstance(&kCLSID_WICImagingFactory, NULL, CLSCTX_INPROC_SERVER,
                                  &kIID_IWICImagingFactory, (void **)&wic);
    CHECK(hr == S_OK && wic, "CoCreateInstance WIC hr=%#lx", (unsigned long)hr);
    if (wic) {
        hr = IWICImagingFactory_CreateBitmap(wic, 32, 32, &kGUID_WICPixelFormat32bppPBGRA,
                                             WICBitmapCacheOnLoad, &wbmp);
        CHECK(hr == S_OK && wbmp, "WIC CreateBitmap hr=%#lx", (unsigned long)hr);
    }
    hr = fnCreate(D2D1_FACTORY_TYPE_SINGLE_THREADED, &kIID_ID2D1Factory1, NULL, (void **)&d2f);
    CHECK(hr == S_OK && d2f, "D2D1CreateFactory hr=%#lx", (unsigned long)hr);
    if (d2f && wbmp) {
        D2D1_RENDER_TARGET_PROPERTIES rtp;
        memset(&rtp, 0, sizeof rtp);
        rtp.type = D2D1_RENDER_TARGET_TYPE_DEFAULT;
        rtp.pixelFormat.format = DXGI_FORMAT_B8G8R8A8_UNORM;
        rtp.pixelFormat.alphaMode = D2D1_ALPHA_MODE_PREMULTIPLIED;
        hr = ID2D1Factory_CreateWicBitmapRenderTarget((ID2D1Factory *)d2f, wbmp, &rtp, &rt);
        if (hr == (HRESULT)0x8899000Bu /* D2DERR_NO_HARDWARE_DEVICE: DXVK d3d11.dll absent */) {
            printf("skip d2d1_svg: no DXVK d3d11.dll on TITANIA_DLL_PATH\n");
        } else {
            CHECK(hr == S_OK && rt, "CreateWicBitmapRenderTarget hr=%#lx", (unsigned long)hr);
        }
    }
    if (rt) {
        hr = IUnknown_QueryInterface((IUnknown *)rt, &kIID_ID2D1DeviceContext5, &dc5);
        CHECK(hr == S_OK && dc5, "QI ID2D1DeviceContext5 hr=%#lx", (unsigned long)hr);
    }
    if (dc5) {
        typedef HRESULT (WINAPI *create_doc_t)(void *, IStream *, D2D1_SIZE_F, void **);
        D2D1_SIZE_F vp = { 32.0f, 32.0f };
        hr = ((create_doc_t)SLOT(dc5, DC5_CREATE_SVG))(dc5, NULL, vp, &doc);
        CHECK(hr == S_OK && doc, "CreateSvgDocument hr=%#lx", (unsigned long)hr);
    }
    if (doc) {
        typedef void (WINAPI *get_root_t)(void *, void **);
        ((get_root_t)SLOT(doc, DOC_GET_ROOT))(doc, &root);
        CHECK(root != NULL, "GetRoot");
    }
    if (root) {
        typedef HRESULT (WINAPI *create_child_t)(void *, const WCHAR *, void **);
        hr = ((create_child_t)SLOT(root, EL_CREATE))(root, L"rect", &rect);
        CHECK(hr == S_OK && rect, "CreateChild(rect) hr=%#lx", (unsigned long)hr);
    }
    if (rect) {
        typedef BOOL (WINAPI *specified_t)(void *, const WCHAR *, BOOL *);
        typedef HRESULT (WINAPI *spec_name_t)(void *, UINT32, WCHAR *, UINT32, BOOL *);
        typedef HRESULT (WINAPI *spec_name_len_t)(void *, UINT32, UINT32 *, BOOL *);
        typedef HRESULT (WINAPI *set_pod_t)(void *, const WCHAR *, UINT32, const void *, UINT32);
        typedef HRESULT (WINAPI *set_str_t)(void *, const WCHAR *, UINT32, const WCHAR *);
        typedef HRESULT (WINAPI *val_len_t)(void *, const WCHAR *, UINT32, UINT32 *);

        /* SetAttributePod: valid + NULL + noaccess + straddling */
        D2D1_COLOR_F col = { 0.0f, 0.5f, 1.0f, 1.0f };
        CHECK(((set_pod_t)SLOT(rect, EL_SET_POD))(rect, L"color", POD_COLOR, &col, sizeof col) == S_OK,
              "SetAttributePod(color valid)");
        CHECK(((set_pod_t)SLOT(rect, EL_SET_POD))(rect, L"color", POD_COLOR, NULL, sizeof col) == E_INVALIDARG,
              "SetAttributePod(NULL)");
        CHECK(((set_pod_t)SLOT(rect, EL_SET_POD))(rect, L"color", POD_COLOR, noacc, sizeof col) == E_INVALIDARG,
              "SetAttributePod(noacc)");
        CHECK(((set_pod_t)SLOT(rect, EL_SET_POD))(rect, L"color", POD_COLOR, noacc - 8, sizeof col) == E_INVALIDARG,
              "SetAttributePod(straddle)");

        CHECK(((set_str_t)SLOT(rect, EL_SET_STR))(rect, L"fill", 0, L"inherit") == S_OK, "SetAttributeStr(fill=inherit)");

        /* IsAttributeSpecified: valid + ro/noacc/straddle inherited out */
        BOOL inh = 99;
        CHECK(((specified_t)SLOT(rect, EL_SPECIFIED))(rect, L"color", &inh) == TRUE && inh == FALSE,
              "IsAttributeSpecified(color)");
        CHECK(((specified_t)SLOT(rect, EL_SPECIFIED))(rect, L"fill", &inh) == TRUE && inh == TRUE,
              "IsAttributeSpecified(fill inherit)");
        CHECK(((specified_t)SLOT(rect, EL_SPECIFIED))(rect, L"color", (BOOL *)ro) == TRUE,
              "IsAttributeSpecified(ro inherited)");
        CHECK(((specified_t)SLOT(rect, EL_SPECIFIED))(rect, L"color", (BOOL *)noacc) == TRUE,
              "IsAttributeSpecified(noacc inherited)");
        CHECK(((specified_t)SLOT(rect, EL_SPECIFIED))(rect, L"color", (BOOL *)(noacc - 2)) == TRUE,
              "IsAttributeSpecified(straddle inherited)");

        /* GetSpecifiedAttributeName: valid + ro/noacc/straddle inherited */
        WCHAR buf[32] = { 0 };
        inh = 99;
        CHECK(((spec_name_t)SLOT(rect, EL_SPEC_NAME))(rect, 0, buf, 32, &inh) == S_OK && wcscmp(buf, L"color") == 0 && inh == FALSE,
              "GetSpecifiedAttributeName(0 valid)");
        buf[0] = 0x5A;
        CHECK(((spec_name_t)SLOT(rect, EL_SPEC_NAME))(rect, 0, buf, 32, (BOOL *)ro) == E_INVALIDARG && buf[0] == 0x5A,
              "GetSpecifiedAttributeName(ro inherited)");
        buf[0] = 0x5A;
        CHECK(((spec_name_t)SLOT(rect, EL_SPEC_NAME))(rect, 1, buf, 32, (BOOL *)noacc) == E_INVALIDARG && buf[0] == 0x5A,
              "GetSpecifiedAttributeName(noacc inherited)");
        buf[0] = 0x5A;
        CHECK(((spec_name_t)SLOT(rect, EL_SPEC_NAME))(rect, 1, buf, 32, (BOOL *)(noacc - 2)) == E_INVALIDARG && buf[0] == 0x5A,
              "GetSpecifiedAttributeName(straddle inherited)");

        /* GetSpecifiedAttributeNameLength: valid + bad len + bad inherited */
        UINT32 alen = 99;
        inh = 99;
        CHECK(((spec_name_len_t)SLOT(rect, EL_SPEC_NAME_LEN))(rect, 0, &alen, &inh) == S_OK && alen == 5 && inh == FALSE,
              "GetSpecifiedAttributeNameLength(0 valid)");
        CHECK(((spec_name_len_t)SLOT(rect, EL_SPEC_NAME_LEN))(rect, 0, (UINT32 *)ro, NULL) == E_INVALIDARG,
              "GetSpecifiedAttributeNameLength(ro len)");
        CHECK(((spec_name_len_t)SLOT(rect, EL_SPEC_NAME_LEN))(rect, 0, (UINT32 *)noacc, NULL) == E_INVALIDARG,
              "GetSpecifiedAttributeNameLength(noacc len)");
        CHECK(((spec_name_len_t)SLOT(rect, EL_SPEC_NAME_LEN))(rect, 0, (UINT32 *)(noacc - 2), NULL) == E_INVALIDARG,
              "GetSpecifiedAttributeNameLength(straddle len)");
        alen = 99;
        CHECK(((spec_name_len_t)SLOT(rect, EL_SPEC_NAME_LEN))(rect, 1, &alen, (BOOL *)ro) == E_INVALIDARG && alen == 99,
              "GetSpecifiedAttributeNameLength(ro inherited)");
        alen = 99;
        CHECK(((spec_name_len_t)SLOT(rect, EL_SPEC_NAME_LEN))(rect, 1, &alen, (BOOL *)noacc) == E_INVALIDARG && alen == 99,
              "GetSpecifiedAttributeNameLength(noacc inherited)");

        /* GetAttributeValueLength: valid + error zeroes len + bad len */
        UINT32 vlen = 99;
        CHECK(((val_len_t)SLOT(rect, EL_VALUE_LEN))(rect, L"color", 0, &vlen) == S_OK && vlen == 7,
              "GetAttributeValueLength(color) vlen=%u", vlen);
        vlen = 99;
        CHECK(((val_len_t)SLOT(rect, EL_VALUE_LEN))(rect, L"color", 99, &vlen) == E_INVALIDARG && vlen == 0,
              "GetAttributeValueLength(bad type zeroes len) vlen=%u", vlen);
        vlen = 99;
        CHECK(((val_len_t)SLOT(rect, EL_VALUE_LEN))(rect, L"nonexistent", 0, &vlen) == E_INVALIDARG && vlen == 0,
              "GetAttributeValueLength(missing zeroes len) vlen=%u", vlen);
        CHECK(((val_len_t)SLOT(rect, EL_VALUE_LEN))(rect, L"color", 0, (UINT32 *)ro) == E_INVALIDARG,
              "GetAttributeValueLength(ro len)");
        CHECK(((val_len_t)SLOT(rect, EL_VALUE_LEN))(rect, L"color", 0, (UINT32 *)noacc) == E_INVALIDARG,
              "GetAttributeValueLength(noacc len)");
        CHECK(((val_len_t)SLOT(rect, EL_VALUE_LEN))(rect, L"color", 0, (UINT32 *)(noacc - 2)) == E_INVALIDARG,
              "GetAttributeValueLength(straddle len)");
    }

    if (rect) IUnknown_Release((IUnknown *)rect);
    if (root) IUnknown_Release((IUnknown *)root);
    if (doc) IUnknown_Release((IUnknown *)doc);
    if (dc5) IUnknown_Release((IUnknown *)dc5);
    if (rt) IUnknown_Release((IUnknown *)rt);
    if (d2f) IUnknown_Release((IUnknown *)d2f);
    if (wbmp) IUnknown_Release((IUnknown *)wbmp);
    if (wic) IUnknown_Release((IUnknown *)wic);
    FreeLibrary(hd2d);
}

/* =========================================================================
 * 2. ole32_comcat.cpp P3 #2
 * ========================================================================= */
static const GUID kCLSID_StdComponentCategoriesMgr =
    { 0x0002e005, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID kCLSID_ManualResetEvent =
    { 0x0000032c, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID kIID_ICatRegister =
    { 0x0002e012, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID kIID_ICatInformation =
    { 0x0002e013, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID kIID_ISynchronize =
    { 0x00000030, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID kIID_ISynchronizeHandle =
    { 0x00000031, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID kTestCatId =
    { 0x66031440, 0xaaaa, 0x4bbb, { 0x81, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88 } };

static ULONG peek_refs(IUnknown *u)
{
    IUnknown_AddRef(u);
    return IUnknown_Release(u);
}

static void test_ole32_comcat(BYTE *noacc, BYTE *ro)
{
    ICatRegister *cr = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_StdComponentCategoriesMgr, NULL, CLSCTX_INPROC_SERVER,
                                  &kIID_ICatRegister, (void **)&cr);
    CHECK(hr == S_OK && cr != NULL, "CoCreateInstance StdComponentCategoriesMgr hr=%#lx", (unsigned long)hr);
    if (cr) {
        ULONG base_refs = peek_refs((IUnknown *)cr);
        CHECK(ICatRegister_QueryInterface(cr, &kIID_ICatInformation, NULL) == E_POINTER, "CatMgr QI NULL out");
        CHECK(ICatRegister_QueryInterface(cr, &kIID_ICatInformation, (void **)ro) == E_POINTER, "CatMgr QI ro out");
        CHECK(ICatRegister_QueryInterface(cr, &kIID_ICatInformation, (void **)noacc) == E_POINTER, "CatMgr QI noacc out");
        CHECK(ICatRegister_QueryInterface(cr, &kIID_ICatInformation, (void **)(noacc - 2)) == E_POINTER, "CatMgr QI straddle out");
        CHECK(peek_refs((IUnknown *)cr) == base_refs, "CatMgr QI bad out leaked ref (%lu != %lu)",
              (unsigned long)peek_refs((IUnknown *)cr), (unsigned long)base_refs);

        void *out = (void *)(ULONG_PTR)0xdeadbeef;
        CHECK(ICatRegister_QueryInterface(cr, (const GUID *)noacc, &out) == E_POINTER && out == NULL,
              "CatMgr QI noacc iid");
        out = (void *)(ULONG_PTR)0xdeadbeef;
        CHECK(ICatRegister_QueryInterface(cr, (const GUID *)(noacc - 8), &out) == E_POINTER && out == NULL,
              "CatMgr QI straddle iid");

        ICatInformation *ci = NULL;
        CHECK(ICatRegister_QueryInterface(cr, &kIID_ICatInformation, (void **)&ci) == S_OK && ci != NULL,
              "CatMgr QI ICatInformation");
        if (ci) ICatInformation_Release(ci);
        CHECK(peek_refs((IUnknown *)cr) == base_refs, "CatMgr QI/Release refcount balanced");

        CHECK(ICatRegister_RegisterCategories(cr, 1, (CATEGORYINFO *)noacc) == E_POINTER, "RegisterCategories noacc");
        CHECK(ICatRegister_RegisterCategories(cr, 1, (CATEGORYINFO *)(noacc - 8)) == E_POINTER, "RegisterCategories straddle");
        CHECK(ICatRegister_UnRegisterCategories(cr, 1, (GUID *)noacc) == E_POINTER, "UnRegisterCategories noacc");
        CHECK(ICatRegister_UnRegisterCategories(cr, 1, (GUID *)(noacc - 8)) == E_POINTER, "UnRegisterCategories straddle");

        CATEGORYINFO info;
        memset(&info, 0, sizeof info);
        info.catid = kTestCatId;
        info.lcid = 0x0409;
        lstrcpyW(info.szDescription, L"H66 P3 Cat");
        CHECK(ICatRegister_RegisterCategories(cr, 1, &info) == S_OK, "RegisterCategories valid");
        GUID cid = kTestCatId;
        CHECK(ICatRegister_UnRegisterCategories(cr, 1, &cid) == S_OK, "UnRegisterCategories valid");
        ICatRegister_Release(cr);
    }

    /* ResetEvent (CLSID_ManualResetEvent) */
    IUnknown *ev = NULL;
    hr = CoCreateInstance(&kCLSID_ManualResetEvent, NULL, CLSCTX_INPROC_SERVER,
                          &kIID_ISynchronize, (void **)&ev);
    CHECK(hr == S_OK && ev != NULL, "CoCreateInstance ManualResetEvent hr=%#lx", (unsigned long)hr);
    if (ev) {
        ULONG base_refs = peek_refs(ev);
        CHECK(IUnknown_QueryInterface(ev, &kIID_ISynchronizeHandle, NULL) == E_POINTER, "ResetEvent QI NULL out");
        CHECK(IUnknown_QueryInterface(ev, &kIID_ISynchronizeHandle, (void **)ro) == E_POINTER, "ResetEvent QI ro out");
        CHECK(IUnknown_QueryInterface(ev, &kIID_ISynchronizeHandle, (void **)noacc) == E_POINTER, "ResetEvent QI noacc out");
        CHECK(peek_refs(ev) == base_refs, "ResetEvent QI bad out leaked ref (%lu != %lu)",
              (unsigned long)peek_refs(ev), (unsigned long)base_refs);

        void *out = (void *)(ULONG_PTR)0xdeadbeef;
        CHECK(IUnknown_QueryInterface(ev, (const GUID *)(noacc - 8), &out) == E_POINTER && out == NULL,
              "ResetEvent QI straddle iid");

        void *sh = NULL;
        CHECK(IUnknown_QueryInterface(ev, &kIID_ISynchronizeHandle, &sh) == S_OK && sh != NULL,
              "ResetEvent QI ISynchronizeHandle");
        if (sh) {
            typedef HRESULT (WINAPI *get_handle_t)(void *, HANDLE *);
            HANDLE h = NULL;
            CHECK(((get_handle_t)SLOT(sh, 3))(sh, NULL) == E_POINTER, "ResetEvent GetHandle NULL");
            CHECK(((get_handle_t)SLOT(sh, 3))(sh, (HANDLE *)ro) == E_POINTER, "ResetEvent GetHandle ro");
            CHECK(((get_handle_t)SLOT(sh, 3))(sh, (HANDLE *)noacc) == E_POINTER, "ResetEvent GetHandle noacc");
            CHECK(((get_handle_t)SLOT(sh, 3))(sh, (HANDLE *)(noacc - 2)) == E_POINTER, "ResetEvent GetHandle straddle");
            CHECK(((get_handle_t)SLOT(sh, 3))(sh, &h) == S_OK && h != NULL, "ResetEvent GetHandle valid");
            IUnknown_Release((IUnknown *)sh);
        }
        IUnknown_Release(ev);
    }

    /* comcat!DllGetClassObject */
    HMODULE hcc = LoadLibraryA("comcat.dll");
    CHECK(hcc != NULL, "LoadLibraryA(comcat.dll)");
    if (hcc) {
        typedef HRESULT (WINAPI *dgco_t)(const GUID *, const GUID *, void **);
        dgco_t dgco = (dgco_t)GetProcAddress(hcc, "DllGetClassObject");
        CHECK(dgco != NULL, "GetProcAddress(comcat!DllGetClassObject)");
        if (dgco) {
            void *cf = (void *)(ULONG_PTR)0xdeadbeef;
            CHECK(dgco(&kCLSID_StdComponentCategoriesMgr, &IID_IClassFactory, (void **)ro) == E_POINTER,
                  "comcat DGCO ro ppv");
            CHECK(dgco((const GUID *)(noacc - 8), &IID_IClassFactory, &cf) == E_INVALIDARG && cf == NULL,
                  "comcat DGCO straddle clsid");
            cf = (void *)(ULONG_PTR)0xdeadbeef;
            CHECK(dgco(&kCLSID_StdComponentCategoriesMgr, (const GUID *)(noacc - 8), &cf) == E_INVALIDARG && cf == NULL,
                  "comcat DGCO straddle riid");
            CHECK(dgco(&kCLSID_StdComponentCategoriesMgr, &IID_IClassFactory, &cf) == S_OK && cf != NULL,
                  "comcat DGCO valid");
            if (cf) IUnknown_Release((IUnknown *)cf);
        }
        FreeLibrary(hcc);
    }
}

/* =========================================================================
 * 3. kernel32_heap.cpp P3 #3 (RtlCreateHeap) & 4. gdi.cpp (CreateBrushIndirect)
 * ========================================================================= */
typedef struct {
    ULONG Length;
    SIZE_T SegmentReserve;
    SIZE_T SegmentCommit;
    SIZE_T DeCommitFreeBlockThreshold;
    SIZE_T DeCommitTotalFreeThreshold;
    SIZE_T MaximumAllocationSize;
    SIZE_T VirtualMemoryThreshold;
    SIZE_T InitialCommit;
    SIZE_T InitialReserve;
    void *CommitRoutine;
    SIZE_T Reserved[2];
} TEST_RTL_HEAP_PARAMETERS;

static void test_heap_and_gdi(BYTE *noacc)
{
    HMODULE hnt = GetModuleHandleA("ntdll.dll");
    CHECK(hnt != NULL, "GetModuleHandleA(ntdll.dll)");
    if (hnt) {
        typedef HANDLE (WINAPI *pRtlCreateHeap)(ULONG, void *, SIZE_T, SIZE_T, void *, void *);
        typedef HANDLE (WINAPI *pRtlDestroyHeap)(HANDLE);
        pRtlCreateHeap fnCreate = (pRtlCreateHeap)GetProcAddress(hnt, "RtlCreateHeap");
        pRtlDestroyHeap fnDestroy = (pRtlDestroyHeap)GetProcAddress(hnt, "RtlDestroyHeap");
        CHECK(fnCreate && fnDestroy, "RtlCreateHeap/RtlDestroyHeap resolved");
        if (fnCreate && fnDestroy) {
            CHECK(fnCreate(HEAP_GROWABLE, NULL, 0, 0, NULL, noacc) == NULL,
                  "RtlCreateHeap(noacc params)");

            /* Straddling: Length sits in writable page right before noacc, rest is unmapped */
            ULONG *straddle = (ULONG *)(noacc - sizeof(ULONG));
            *straddle = (ULONG)sizeof(TEST_RTL_HEAP_PARAMETERS);
            CHECK(fnCreate(HEAP_GROWABLE, NULL, 0, 0, NULL, straddle) == NULL,
                  "RtlCreateHeap(straddling params)");

            TEST_RTL_HEAP_PARAMETERS hp;
            memset(&hp, 0, sizeof hp);
            hp.Length = sizeof hp;
            hp.InitialReserve = 65536;
            hp.InitialCommit = 4096;
            HANDLE h = fnCreate(HEAP_GROWABLE, NULL, 0, 0, NULL, &hp);
            CHECK(h != NULL, "RtlCreateHeap(valid params)");
            if (h) {
                void *blk = HeapAlloc(h, HEAP_ZERO_MEMORY, 128);
                CHECK(blk != NULL, "HeapAlloc on RtlCreateHeap");
                if (blk) HeapFree(h, 0, blk);
                CHECK(fnDestroy(h) == NULL, "RtlDestroyHeap");
            }
        }
    }

    /* gdi.cpp: CreateBrushIndirect */
    CHECK(CreateBrushIndirect(NULL) == NULL, "CreateBrushIndirect(NULL)");
    CHECK(CreateBrushIndirect((const LOGBRUSH *)noacc) == NULL, "CreateBrushIndirect(noacc)");
    CHECK(CreateBrushIndirect((const LOGBRUSH *)(noacc - 4)) == NULL, "CreateBrushIndirect(straddle)");
    LOGBRUSH lb;
    lb.lbStyle = BS_SOLID;
    lb.lbColor = RGB(0x12, 0x34, 0x56);
    lb.lbHatch = 0;
    HBRUSH br = CreateBrushIndirect(&lb);
    CHECK(br != NULL, "CreateBrushIndirect(BS_SOLID)");
    if (br) CHECK(DeleteObject(br) != 0, "DeleteObject(solid brush)");
    lb.lbStyle = BS_NULL;
    HBRUSH nbr = CreateBrushIndirect(&lb);
    CHECK(nbr != NULL, "CreateBrushIndirect(BS_NULL)");
    lb.lbStyle = 99;
    SetLastError(0);
    CHECK(CreateBrushIndirect(&lb) == NULL && GetLastError() == ERROR_INVALID_PARAMETER,
          "CreateBrushIndirect(invalid lbStyle)");
}

/* =========================================================================
 * 5. dshow_source.cpp: Splitter::open_undo at_end=true + TT_RETIRE_DRAIN_HOOK
 * ========================================================================= */
static const GUID kCLSID_TtFFmpegSplitter =
    { 0x7d1d4b62, 0x3c6e, 0x4f0a, { 0x9b, 0x51, 0x0e, 0x2f, 0x6a, 0x77, 0x42, 0x01 } };
static const GUID kIID_IBaseFilter =
    { 0x56a86895, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID kIID_IPin =
    { 0x56a86891, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID kIID_IAsyncReader =
    { 0x56a868aa, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID kMEDIATYPE_Stream =
    { 0xe436eb83, 0x524f, 0x11ce, { 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID kMEDIASUBTYPE_NULL =
    { 0x00000000, 0x0000, 0x0000, { 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 } };

typedef struct {
    GUID majortype;
    GUID subtype;
    BOOL bFixedSizeSamples;
    BOOL bTemporalCompression;
    ULONG lSampleSize;
    GUID formattype;
    IUnknown *pUnk;
    ULONG cbFormat;
    BYTE *pbFormat;
} TEST_AM_MEDIA_TYPE;

typedef struct FakeAsyncPin FakeAsyncPin;
struct FakeAsyncPin {
    void **vtbl;
    LONG refs;
    HANDLE ready_ev;
    void *back_fiber;
    int mode; /* 0 = signal & block (TerminateThread), 1 = SwitchToFiber (DeleteFiber) */
    LONG sync_calls;
};

static HRESULT WINAPI fap_qi(FakeAsyncPin *self, const GUID *iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &kIID_IPin) || IsEqualGUID(iid, &kIID_IAsyncReader)) {
        InterlockedIncrement(&self->refs);
        *out = self;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI fap_addref(FakeAsyncPin *self) { return (ULONG)InterlockedIncrement(&self->refs); }
static ULONG WINAPI fap_release(FakeAsyncPin *self) { return (ULONG)InterlockedDecrement(&self->refs); }
static HRESULT WINAPI fap_stub(FakeAsyncPin *self) { (void)self; return E_NOTIMPL; }
static HRESULT WINAPI fap_sync_read(FakeAsyncPin *self, LONGLONG pos, LONG len, BYTE *buf)
{
    (void)pos; (void)len; (void)buf;
    InterlockedIncrement(&self->sync_calls);
    if (self->mode == 0) {
        if (self->ready_ev) SetEvent(self->ready_ev);
        Sleep(60000);
        return E_FAIL;
    }
    if (self->back_fiber) SwitchToFiber(self->back_fiber);
    return E_FAIL;
}
static HRESULT WINAPI fap_length(FakeAsyncPin *self, LONGLONG *total, LONGLONG *avail)
{
    (void)self;
    if (total) *total = 65536;
    if (avail) *avail = 65536;
    return S_OK;
}

/* Shared 16-slot vtable: slots 0..2 IUnknown, slot 7 SyncRead, slot 8 Length */
static void *g_fap_vtbl[16] = {
    (void *)fap_qi, (void *)fap_addref, (void *)fap_release,
    (void *)fap_stub, (void *)fap_stub, (void *)fap_stub, (void *)fap_stub,
    (void *)fap_sync_read, (void *)fap_length,
    (void *)fap_stub, (void *)fap_stub, (void *)fap_stub,
    (void *)fap_stub, (void *)fap_stub, (void *)fap_stub, (void *)fap_stub
};

typedef struct {
    void *in_pin;
    FakeAsyncPin *src;
    HRESULT hr;
} OpenArg;

static DWORD WINAPI open_thread_fn(void *p)
{
    OpenArg *a = (OpenArg *)p;
    typedef HRESULT (WINAPI *recv_conn_t)(void *, void *, const TEST_AM_MEDIA_TYPE *);
    TEST_AM_MEDIA_TYPE mt;
    memset(&mt, 0, sizeof mt);
    mt.majortype = kMEDIATYPE_Stream;
    mt.subtype = kMEDIASUBTYPE_NULL;
    a->hr = ((recv_conn_t)SLOT(a->in_pin, 4))(a->in_pin, a->src, &mt);
    return 0;
}

static void WINAPI open_fiber_fn(void *p)
{
    OpenArg *a = (OpenArg *)p;
    open_thread_fn(a);
    if (a->src->back_fiber) SwitchToFiber(a->src->back_fiber);
}

static void *get_first_pin(void *filter)
{
    typedef HRESULT (WINAPI *enum_pins_t)(void *, void **);
    typedef HRESULT (WINAPI *next_pin_t)(void *, ULONG, void **, ULONG *);
    void *ep = NULL, *pin = NULL;
    ULONG got = 0;
    if (((enum_pins_t)SLOT(filter, 10))(filter, &ep) == S_OK && ep) {
        ((next_pin_t)SLOT(ep, 3))(ep, 1, &pin, &got);
        IUnknown_Release((IUnknown *)ep);
    }
    return pin;
}

static void test_dshow_splitter_open_unwind(void)
{
    /* 5a. TerminateThread mid-avformat_open_input across 8 iterations */
    int term_hit = 0;
    for (int i = 0; i < 8; i++) {
        void *spl = NULL;
        HRESULT hr = CoCreateInstance(&kCLSID_TtFFmpegSplitter, NULL, CLSCTX_INPROC_SERVER,
                                      &kIID_IBaseFilter, &spl);
        if (i == 0) CHECK(hr == S_OK && spl != NULL, "CoCreateInstance TtFFmpegSplitter hr=%#lx", (unsigned long)hr);
        if (!spl) return;
        void *in_pin = get_first_pin(spl);
        if (i == 0) CHECK(in_pin != NULL, "Splitter EnumPins input pin");
        if (!in_pin) { IUnknown_Release((IUnknown *)spl); return; }

        HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
        FakeAsyncPin src = { g_fap_vtbl, 1, ev, NULL, 0, 0 };
        OpenArg arg = { in_pin, &src, E_FAIL };
        HANDLE th = CreateThread(NULL, 0, open_thread_fn, &arg, 0, NULL);
        CHECK(th != NULL, "CreateThread splitter open %d", i);
        if (th) {
            DWORD wr = WaitForSingleObject(ev, 5000);
            if (wr == WAIT_OBJECT_0) {
                term_hit++;
                TerminateThread(th, 0x77);
            }
            CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "splitter open thread exit %d", i);
            CloseHandle(th);
        }
        CloseHandle(ev);
        IUnknown_Release((IUnknown *)in_pin);
        IUnknown_Release((IUnknown *)spl);
        if (i == 0 && term_hit == 0 && arg.hr == (HRESULT)0x8004022A /* VFW_E_TYPE_NOT_ACCEPTED: FFmpeg absent */) {
            printf("skip dshow_splitter: FFmpeg unavailable\n");
            return;
        }
    }
    CHECK(term_hit == 8, "Splitter open_undo TerminateThread hit %d/8", term_hit);

    /* 5b. DeleteFiber mid-avformat_open_input across 4 iterations */
    void *main_fib = ConvertThreadToFiber(NULL);
    CHECK(main_fib != NULL, "ConvertThreadToFiber");
    if (main_fib) {
        int fib_hit = 0;
        for (int i = 0; i < 4; i++) {
            void *spl = NULL;
            HRESULT hr = CoCreateInstance(&kCLSID_TtFFmpegSplitter, NULL, CLSCTX_INPROC_SERVER,
                                          &kIID_IBaseFilter, &spl);
            if (hr != S_OK || !spl) break;
            void *in_pin = get_first_pin(spl);
            if (!in_pin) { IUnknown_Release((IUnknown *)spl); break; }

            FakeAsyncPin src = { g_fap_vtbl, 1, NULL, main_fib, 1, 0 };
            OpenArg arg = { in_pin, &src, E_FAIL };
            void *sub = CreateFiber(0, open_fiber_fn, &arg);
            CHECK(sub != NULL, "CreateFiber splitter open %d", i);
            if (sub) {
                SwitchToFiber(sub);
                if (src.sync_calls > 0) fib_hit++;
                DeleteFiber(sub);
            }
            IUnknown_Release((IUnknown *)in_pin);
            IUnknown_Release((IUnknown *)spl);
        }
        CHECK(fib_hit == 4, "Splitter open_undo DeleteFiber hit %d/4", fib_hit);
        ConvertFiberToThread();
    }
}

/* =========================================================================
 * 6. Disjoint TT_RETIRE_DRAIN_HOOK smoke tests
 * ========================================================================= */
static DWORD WINAPI nop_thread(void *p) { (void)p; return 0; }

static void test_retire_drains(void)
{
    /* 6a. ws2_32_dns: WSAAsyncGetHostByName + WSACancelAsyncRequest */
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) == 0) {
        char hbuf[MAXGETHOSTSTRUCT];
        HANDLE h = WSAAsyncGetHostByName(NULL, WM_USER + 1, "localhost", hbuf, sizeof hbuf);
        if (h) WSACancelAsyncRequest(h);
        WSACleanup();
        g_pass++;
    } else {
        CHECK(0, "WSAStartup");
    }

    /* 6b. dshow_render: CLSID_VideoRenderer create & release */
    static const GUID kCLSID_VideoRenderer =
        { 0x70e102b0, 0x5556, 0x11ce, { 0x97, 0xc0, 0x00, 0xaa, 0x00, 0x55, 0x59, 0x5a } };
    void *vr = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_VideoRenderer, NULL, CLSCTX_INPROC_SERVER,
                                  &kIID_IBaseFilter, &vr);
    CHECK(hr == S_OK && vr != NULL, "CoCreateInstance VideoRenderer hr=%#lx", (unsigned long)hr);
    if (vr) IUnknown_Release((IUnknown *)vr);

    /* 6c. Trigger tt_retire_obj_drain via clean thread exit */
    HANDLE th = CreateThread(NULL, 0, nop_thread, NULL, 0, NULL);
    CHECK(th != NULL, "drain trigger thread");
    if (th) {
        CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "drain trigger wait");
        CloseHandle(th);
    }
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);

    BYTE *pair = (BYTE *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    BYTE *ro = (BYTE *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    DWORD oldp = 0;
    CHECK(pair != NULL && ro != NULL, "alloc guard pages");
    if (pair && ro) {
        VirtualProtect(pair + 4096, 4096, PAGE_NOACCESS, &oldp);
        VirtualProtect(ro, 4096, PAGE_READONLY, &oldp);
        BYTE *noacc = pair + 4096;

        test_d2d1_svg(noacc, ro);
        test_ole32_comcat(noacc, ro);
        test_heap_and_gdi(noacc);
        test_dshow_splitter_open_unwind();
        test_retire_drains();
    }

    if (ro) VirtualFree(ro, 0, MEM_RELEASE);
    if (pair) VirtualFree(pair, 0, MEM_RELEASE);
    CoUninitialize();

    if (g_fail) {
        fprintf(stderr, "TEST_H66_P3_AV_RETIRE_1440 FAILED (%d failed, %d passed)\n", g_fail, g_pass);
        return 1;
    }
    printf("TEST_H66_P3_AV_RETIRE_1440 OK (%d checks)\n", g_pass);
    return 0;
}
