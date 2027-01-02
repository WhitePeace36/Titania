/* Regression test for Hunt 85 Wave 0 (H84-AV-12 Part 4):
 * Fault-safe COM out-pointer clears and AddRef/new-object publish with Release rollback
 * across:
 *   - src/dshow_classes.cpp (devenum, wmp, qedit, amstream)
 *   - src/p2_web_ifaces.cpp (XMLDSOControl, SoftDistExt, SAXXMLReader60 VBSAX/MXFilter tear-offs)
 *   - src/p2_web_mshtml_classes.cpp (HTMLDocument, ClassFactory, ConnectionPoint, HTMLLoadOptions, ImgCtx, ZoneIdentifier)
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int g_fail;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

static void **g_ro_out;
static void **g_na_out;

/* Helper: measure live refcount via AddRef()+Release() without disturbing balance. */
static ULONG peek_refcount(IUnknown *u)
{
    u->lpVtbl->AddRef(u);
    return u->lpVtbl->Release(u);
}

/* Verify QI with NULL, PAGE_READONLY, PAGE_NOACCESS fails with E_POINTER & zero ref leak,
 * and valid QI succeeds and releases cleanly back to baseline refcount. */
static void check_qi_fault_safe(const char *tag, IUnknown *u, const IID *iid)
{
    ULONG base = peek_refcount(u);
    HRESULT hr;
    void *rw = (void *)(uintptr_t)0xDEADBEEFu;

    hr = u->lpVtbl->QueryInterface(u, iid, NULL);
    CHECK(hr == E_POINTER, "%s QI(NULL) hr=0x%08lx", tag, (unsigned long)hr);
    CHECK(peek_refcount(u) == base, "%s QI(NULL) ref leak %lu != %lu",
          tag, (unsigned long)peek_refcount(u), (unsigned long)base);

    hr = u->lpVtbl->QueryInterface(u, iid, g_ro_out);
    CHECK(hr == E_POINTER, "%s QI(RO) hr=0x%08lx", tag, (unsigned long)hr);
    CHECK(peek_refcount(u) == base, "%s QI(RO) ref leak %lu != %lu",
          tag, (unsigned long)peek_refcount(u), (unsigned long)base);

    hr = u->lpVtbl->QueryInterface(u, iid, g_na_out);
    CHECK(hr == E_POINTER, "%s QI(NOACCESS) hr=0x%08lx", tag, (unsigned long)hr);
    CHECK(peek_refcount(u) == base, "%s QI(NOACCESS) ref leak %lu != %lu",
          tag, (unsigned long)peek_refcount(u), (unsigned long)base);

    hr = u->lpVtbl->QueryInterface(u, iid, &rw);
    CHECK(hr == S_OK && rw != NULL, "%s QI(RW) hr=0x%08lx ptr=%p", tag, (unsigned long)hr, rw);
    if (SUCCEEDED(hr) && rw) {
        IUnknown *p = (IUnknown *)rw;
        p->lpVtbl->Release(p);
    }
    CHECK(peek_refcount(u) == base, "%s QI(RW)+Release ref %lu != %lu",
          tag, (unsigned long)peek_refcount(u), (unsigned long)base);
}

/* ---- 1. src/dshow_classes.cpp ---- */
static const CLSID CLSID_SystemDeviceEnum_t  = { 0x62be5d10, 0x60eb, 0x11d0, { 0xbd,0x3b,0x00,0xa0,0xc9,0x11,0xce,0x86 } };
static const IID   IID_ICreateDevEnum_t      = { 0x29840822, 0x5b84, 0x11d0, { 0xbd,0x3b,0x00,0xa0,0xc9,0x11,0xce,0x86 } };
static const CLSID CLSID_WindowsMediaPlayer_t = { 0x6bf52a52, 0x394a, 0x11d3, { 0xb1,0x53,0x00,0xc0,0x4f,0x79,0xfa,0xa6 } };
static const IID   IID_IWMPPlayer4_t         = { 0x6c497d62, 0x8919, 0x413c, { 0x82,0xdb,0xe9,0x35,0xfb,0x3e,0xc5,0x84 } };
static const IID   IID_IWMPSettings_t        = { 0x9104d1ab, 0x80c9, 0x4fed, { 0xab,0xf0,0x2e,0x64,0x17,0xa6,0xdf,0x14 } };
static const IID   IID_IConnectionPointContainer_t = { 0xb196b284, 0xbab4, 0x101a, { 0xb6,0x9c,0x00,0xaa,0x00,0x34,0x1d,0x07 } };
static const CLSID CLSID_AMTimeline_t        = { 0x78530b75, 0x61f9, 0x11d2, { 0x8c,0xad,0x00,0xa0,0x24,0x58,0x09,0x02 } };
static const IID   IID_IAMTimeline_t         = { 0x78530b74, 0x61f9, 0x11d2, { 0x8c,0xad,0x00,0xa0,0x24,0x58,0x09,0x02 } };
static const CLSID CLSID_AMMultiMediaStream_t = { 0x49c47ce5, 0x9ba4, 0x11d0, { 0x82,0x12,0x00,0xc0,0x4f,0xc3,0x2c,0x45 } };
static const IID   IID_IAMMultiMediaStream_t = { 0xbebe595c, 0x9a6f, 0x11d0, { 0x8f,0xde,0x00,0xc0,0x4f,0xd9,0x18,0x9d } };

typedef HRESULT (WINAPI *fn_DllGetClassObject)(REFCLSID, REFIID, void **);
typedef HRESULT (WINAPI *fn_GetDispOut)(void *self, void **out);
typedef HRESULT (WINAPI *fn_CreateEmptyNode)(void *self, void **obj, DWORD type);
typedef HRESULT (WINAPI *fn_GetGroup)(void *self, void **grp, LONG idx);
typedef HRESULT (WINAPI *fn_EnumCP)(void *self, void **out);
typedef HRESULT (WINAPI *fn_FindCP)(void *self, REFIID riid, void **out);
typedef HRESULT (WINAPI *fn_GetCPC)(void *self, void **out);

static void test_dshow_classes(void)
{
    /* devenum.dll DllGetClassObject + ClassFactory + SystemDeviceEnum */
    HMODULE hDev = LoadLibraryA("devenum.dll");
    CHECK(hDev != NULL, "LoadLibrary(devenum.dll)");
    if (hDev) {
        fn_DllGetClassObject gco = (fn_DllGetClassObject)(void *)GetProcAddress(hDev, "DllGetClassObject");
        CHECK(gco != NULL, "devenum DllGetClassObject");
        if (gco) {
            CHECK(gco(&CLSID_SystemDeviceEnum_t, &IID_IClassFactory, NULL) == E_POINTER, "devenum GCO NULL");
            CHECK(gco(&CLSID_SystemDeviceEnum_t, &IID_IClassFactory, g_ro_out) == E_POINTER, "devenum GCO RO");
            CHECK(gco(&CLSID_SystemDeviceEnum_t, &IID_IClassFactory, g_na_out) == E_POINTER, "devenum GCO NA");

            IClassFactory *cf = NULL;
            HRESULT hr = gco(&CLSID_SystemDeviceEnum_t, &IID_IClassFactory, (void **)&cf);
            CHECK(hr == S_OK && cf != NULL, "devenum GCO RW hr=0x%08lx", (unsigned long)hr);
            if (SUCCEEDED(hr) && cf) {
                check_qi_fault_safe("devenum CF", (IUnknown *)cf, &IID_IClassFactory);
                ULONG cf_base = peek_refcount((IUnknown *)cf);
                CHECK(cf->lpVtbl->CreateInstance(cf, NULL, &IID_ICreateDevEnum_t, NULL) == E_POINTER, "CF CreateInstance NULL");
                CHECK(cf->lpVtbl->CreateInstance(cf, NULL, &IID_ICreateDevEnum_t, g_ro_out) == E_POINTER, "CF CreateInstance RO");
                CHECK(cf->lpVtbl->CreateInstance(cf, NULL, &IID_ICreateDevEnum_t, g_na_out) == E_POINTER, "CF CreateInstance NA");
                CHECK(peek_refcount((IUnknown *)cf) == cf_base, "devenum CF ref leak");

                IUnknown *de = NULL;
                hr = cf->lpVtbl->CreateInstance(cf, NULL, &IID_ICreateDevEnum_t, (void **)&de);
                CHECK(hr == S_OK && de != NULL, "SystemDeviceEnum CreateInstance hr=0x%08lx", (unsigned long)hr);
                if (SUCCEEDED(hr) && de) {
                    check_qi_fault_safe("SystemDeviceEnum", de, &IID_ICreateDevEnum_t);
                    CHECK(de->lpVtbl->Release(de) == 0, "SystemDeviceEnum final release != 0");
                }
                CHECK(cf->lpVtbl->Release(cf) == 0, "devenum CF final release != 0");
            }
        }
    }

    /* wmp.dll WindowsMediaPlayer QI + getters + CPC */
    IUnknown *wmp = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_WindowsMediaPlayer_t, NULL, CLSCTX_INPROC_SERVER, &IID_IWMPPlayer4_t, (void **)&wmp);
    CHECK(hr == S_OK && wmp != NULL, "CoCreateInstance(WMP) hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && wmp) {
        check_qi_fault_safe("WMP IUnknown", wmp, &IID_IUnknown);
        check_qi_fault_safe("WMP IWMPPlayer4", wmp, &IID_IWMPPlayer4_t);
        check_qi_fault_safe("WMP IWMPSettings", wmp, &IID_IWMPSettings_t);
        check_qi_fault_safe("WMP ICPC", wmp, &IID_IConnectionPointContainer_t);

        /* IWMPCore vtable: IUnknown(0..2) IDispatch(3..6) close(7) get_URL(8) put_URL(9)
         * get_openState(10) get_playState(11) get_controls(12) get_settings(13)
         * get_currentMedia(14) put_currentMedia(15) get_mediaCollection(16)
         * get_playlistCollection(17) get_versionInfo(18) launchURL(19) get_network(20)
         * get_currentPlaylist(21) */
        void **vt = *(void ***)wmp;
        fn_GetDispOut get_controls = (fn_GetDispOut)vt[12];
        fn_GetDispOut get_settings = (fn_GetDispOut)vt[13];
        fn_GetDispOut get_network  = (fn_GetDispOut)vt[20];
        fn_GetDispOut get_cur_pl   = (fn_GetDispOut)vt[21];

        ULONG base = peek_refcount(wmp);
        CHECK(get_controls(wmp, NULL) == E_POINTER, "WMP get_controls NULL");
        CHECK(get_controls(wmp, g_ro_out) == E_POINTER, "WMP get_controls RO");
        CHECK(get_controls(wmp, g_na_out) == E_POINTER, "WMP get_controls NA");
        CHECK(peek_refcount(wmp) == base, "WMP get_controls ref leak");

        CHECK(get_settings(wmp, g_ro_out) == E_POINTER, "WMP get_settings RO");
        CHECK(get_settings(wmp, g_na_out) == E_POINTER, "WMP get_settings NA");
        CHECK(peek_refcount(wmp) == base, "WMP get_settings ref leak");

        CHECK(get_network(wmp, g_ro_out) == E_POINTER, "WMP get_network RO");
        CHECK(get_network(wmp, g_na_out) == E_POINTER, "WMP get_network NA");
        CHECK(peek_refcount(wmp) == base, "WMP get_network ref leak");

        CHECK(get_cur_pl(wmp, g_ro_out) == E_POINTER, "WMP get_currentPlaylist RO");
        CHECK(get_cur_pl(wmp, g_na_out) == E_POINTER, "WMP get_currentPlaylist NA");
        CHECK(peek_refcount(wmp) == base, "WMP get_currentPlaylist ref leak");

        void *ctrl = NULL, *pl = NULL;
        CHECK(get_controls(wmp, &ctrl) == S_OK && ctrl != NULL, "WMP get_controls RW");
        if (ctrl) ((IUnknown *)ctrl)->lpVtbl->Release((IUnknown *)ctrl);
        CHECK(get_cur_pl(wmp, &pl) == S_OK && pl != NULL, "WMP get_currentPlaylist RW");
        if (pl) ((IUnknown *)pl)->lpVtbl->Release((IUnknown *)pl);
        CHECK(peek_refcount(wmp) == base, "WMP getters RW ref leak");

        /* IConnectionPointContainer */
        IUnknown *cpc = NULL;
        hr = wmp->lpVtbl->QueryInterface(wmp, &IID_IConnectionPointContainer_t, (void **)&cpc);
        CHECK(hr == S_OK && cpc != NULL, "WMP QI ICPC hr=0x%08lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && cpc) {
            void **cv = *(void ***)cpc;
            fn_EnumCP enum_cp = (fn_EnumCP)cv[3];
            fn_FindCP find_cp = (fn_FindCP)cv[4];
            ULONG cbase = peek_refcount(wmp);
            CHECK(enum_cp(cpc, g_ro_out) == E_POINTER, "WMP EnumCP RO");
            CHECK(enum_cp(cpc, g_na_out) == E_POINTER, "WMP EnumCP NA");
            CHECK(find_cp(cpc, &IID_IDispatch, g_ro_out) == E_POINTER, "WMP FindCP RO");
            CHECK(find_cp(cpc, &IID_IDispatch, g_na_out) == E_POINTER, "WMP FindCP NA");
            CHECK(peek_refcount(wmp) == cbase, "WMP CPC ref leak");
            cpc->lpVtbl->Release(cpc);
        }
        CHECK(wmp->lpVtbl->Release(wmp) == 0, "WMP final release != 0");
    }

    /* qedit.dll AMTimeline QI + CreateEmptyNode + GetGroup */
    IUnknown *tl = NULL;
    hr = CoCreateInstance(&CLSID_AMTimeline_t, NULL, CLSCTX_INPROC_SERVER, &IID_IAMTimeline_t, (void **)&tl);
    CHECK(hr == S_OK && tl != NULL, "CoCreateInstance(AMTimeline) hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && tl) {
        check_qi_fault_safe("AMTimeline", tl, &IID_IAMTimeline_t);
        void **tv = *(void ***)tl;
        fn_CreateEmptyNode create_node = (fn_CreateEmptyNode)tv[3];
        fn_GetGroup get_group = (fn_GetGroup)tv[6];
        CHECK(create_node(tl, NULL, 128) == E_POINTER, "AMTimeline CreateEmptyNode NULL");
        CHECK(create_node(tl, g_ro_out, 128) == E_POINTER, "AMTimeline CreateEmptyNode RO");
        CHECK(create_node(tl, g_na_out, 128) == E_POINTER, "AMTimeline CreateEmptyNode NA");
        void *sentinel = (void *)(uintptr_t)0x12345678u;
        CHECK(create_node(tl, &sentinel, 9999) == E_INVALIDARG && sentinel == (void *)(uintptr_t)0x12345678u,
              "AMTimeline CreateEmptyNode invalid type preserves *obj");
        CHECK(get_group(tl, g_ro_out, 0) == E_POINTER, "AMTimeline GetGroup RO");
        CHECK(get_group(tl, g_na_out, 0) == E_POINTER, "AMTimeline GetGroup NA");
        void *node = NULL;
        CHECK(create_node(tl, &node, 128) == S_OK && node != NULL, "AMTimeline CreateEmptyNode RW");
        if (node) ((IUnknown *)node)->lpVtbl->Release((IUnknown *)node);
        CHECK(tl->lpVtbl->Release(tl) == 0, "AMTimeline final release != 0");
    }

    /* amstream.dll AMMultiMediaStream QI */
    IUnknown *ams = NULL;
    hr = CoCreateInstance(&CLSID_AMMultiMediaStream_t, NULL, CLSCTX_INPROC_SERVER, &IID_IAMMultiMediaStream_t, (void **)&ams);
    CHECK(hr == S_OK && ams != NULL, "CoCreateInstance(AMMultiMediaStream) hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && ams) {
        check_qi_fault_safe("AMMultiMediaStream", ams, &IID_IAMMultiMediaStream_t);
        CHECK(ams->lpVtbl->Release(ams) == 0, "AMMultiMediaStream final release != 0");
    }
}

/* ---- 2. src/p2_web_ifaces.cpp ---- */
static const CLSID CLSID_XMLDSOControl_t     = { 0x550dda30, 0x0541, 0x11d2, { 0x9c,0xa9,0x00,0x60,0xb0,0xec,0x3d,0x39 } };
static const IID   IID_IDSOControl_t         = { 0x310afa62, 0x0575, 0x11d2, { 0x9c,0xa9,0x00,0x60,0xb0,0xec,0x3d,0x39 } };
static const CLSID CLSID_SoftDistExt_t       = { 0xb15b8dc0, 0xc7e1, 0x11d0, { 0x86,0x80,0x00,0xaa,0x00,0xbd,0xcb,0x71 } };
static const IID   IID_ISoftDistExt_t        = { 0xb15b8dc1, 0xc7e1, 0x11d0, { 0x86,0x80,0x00,0xaa,0x00,0xbd,0xcb,0x71 } };
static const CLSID CLSID_SAXXMLReader60_t    = { 0x88d96a0c, 0xf192, 0x11d4, { 0xa6,0x5f,0x00,0x40,0x96,0x32,0x51,0xe5 } };
static const IID   IID_IVBSAXXMLReader_t     = { 0x8c033caa, 0x6cd6, 0x4f73, { 0xb7,0x28,0x45,0x31,0xaf,0x74,0x94,0x5f } };
static const IID   IID_IMXXMLFilter_t        = { 0xc90352f7, 0x643c, 0x4fbc, { 0xbb,0x23,0xe9,0x96,0xeb,0x2d,0x51,0xfd } };

typedef HRESULT (WINAPI *fn_GetTypeInfo)(void *self, UINT idx, LCID lcid, void **ti);

static void test_p2_web_ifaces(void)
{
    /* XMLDSOControl */
    IUnknown *dso = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_XMLDSOControl_t, NULL, CLSCTX_INPROC_SERVER, &IID_IDSOControl_t, (void **)&dso);
    CHECK(hr == S_OK && dso != NULL, "CoCreateInstance(XMLDSOControl) hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && dso) {
        check_qi_fault_safe("XMLDSOControl IUnknown", dso, &IID_IUnknown);
        check_qi_fault_safe("XMLDSOControl IDSOControl", dso, &IID_IDSOControl_t);
        void **dv = *(void ***)dso;
        fn_GetDispOut get_doc = (fn_GetDispOut)dv[7]; /* IUnknown(0..2) IDispatch(3..6) get_XMLDocument(7) */
        ULONG base = peek_refcount(dso);
        CHECK(get_doc(dso, NULL) == E_POINTER, "DSO get_XMLDocument NULL");
        CHECK(get_doc(dso, g_ro_out) == E_POINTER, "DSO get_XMLDocument RO");
        CHECK(get_doc(dso, g_na_out) == E_POINTER, "DSO get_XMLDocument NA");
        CHECK(peek_refcount(dso) == base, "DSO get_XMLDocument ref leak");
        void *doc = NULL;
        CHECK(get_doc(dso, &doc) == S_OK && doc != NULL, "DSO get_XMLDocument RW");
        if (doc) ((IUnknown *)doc)->lpVtbl->Release((IUnknown *)doc);
        CHECK(dso->lpVtbl->Release(dso) == 0, "XMLDSOControl final release != 0");
    }

    /* SoftDistExt */
    IUnknown *sde = NULL;
    hr = CoCreateInstance(&CLSID_SoftDistExt_t, NULL, CLSCTX_INPROC_SERVER, &IID_ISoftDistExt_t, (void **)&sde);
    CHECK(hr == S_OK && sde != NULL, "CoCreateInstance(SoftDistExt) hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && sde) {
        check_qi_fault_safe("SoftDistExt", sde, &IID_ISoftDistExt_t);
        CHECK(sde->lpVtbl->Release(sde) == 0, "SoftDistExt final release != 0");
    }

    /* SAXXMLReader60 -> VBSAXXMLReaderObj + MXXMLFilterObj + GetTypeInfo */
    IUnknown *sax = NULL;
    hr = CoCreateInstance(&CLSID_SAXXMLReader60_t, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&sax);
    CHECK(hr == S_OK && sax != NULL, "CoCreateInstance(SAXXMLReader60) hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && sax) {
        check_qi_fault_safe("SAXXMLReader60 IVBSAXXMLReader", sax, &IID_IVBSAXXMLReader_t);
        check_qi_fault_safe("SAXXMLReader60 IMXXMLFilter", sax, &IID_IMXXMLFilter_t);

        IUnknown *vbr = NULL;
        hr = sax->lpVtbl->QueryInterface(sax, &IID_IVBSAXXMLReader_t, (void **)&vbr);
        CHECK(hr == S_OK && vbr != NULL, "SAXXMLReader60 QI IVBSAXXMLReader hr=0x%08lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && vbr) {
            check_qi_fault_safe("VBSAXXMLReader", vbr, &IID_IVBSAXXMLReader_t);
            void **vv = *(void ***)vbr;
            fn_GetTypeInfo get_ti = (fn_GetTypeInfo)vv[4]; /* IDispatch::GetTypeInfo */
            CHECK(get_ti(vbr, 0, 0, NULL) == E_POINTER, "VBSAX GetTypeInfo NULL");
            CHECK(get_ti(vbr, 0, 0, g_ro_out) == E_POINTER, "VBSAX GetTypeInfo RO");
            CHECK(get_ti(vbr, 0, 0, g_na_out) == E_POINTER, "VBSAX GetTypeInfo NA");
            void *ti = NULL;
            CHECK(get_ti(vbr, 0, 0, &ti) == S_OK && ti != NULL, "VBSAX GetTypeInfo RW");
            if (ti) {
                check_qi_fault_safe("SimpleSaxTypeInfo", (IUnknown *)ti, &IID_IUnknown);
                ((IUnknown *)ti)->lpVtbl->Release((IUnknown *)ti);
            }
            vbr->lpVtbl->Release(vbr);
        }
        CHECK(sax->lpVtbl->Release(sax) == 0, "SAXXMLReader60 final release != 0");
    }
}

/* ---- 3. src/p2_web_mshtml_classes.cpp ---- */
static const CLSID CLSID_HTMLDocument_t      = { 0x25336920, 0x03f9, 0x11cf, { 0x8f,0xd0,0x00,0xaa,0x00,0x68,0x6f,0x13 } };
static const IID   IID_IHTMLDocument2_t      = { 0x332c4425, 0x26cb, 0x11d0, { 0xb4,0x83,0x00,0xc0,0x4f,0xd9,0x01,0x19 } };
static const CLSID CLSID_HTMLLoadOptions_t   = { 0x18845040, 0x0fa5, 0x11d1, { 0xba,0x19,0x00,0xc0,0x4f,0xd9,0x12,0xd0 } };
static const CLSID CLSID_IImgCtx_t           = { 0x3050f3d6, 0x98b5, 0x11cf, { 0xbb,0x82,0x00,0xaa,0x00,0xbd,0xce,0x0b } };
static const CLSID CLSID_ZoneIdentifier_t    = { 0x0968e258, 0x16c7, 0x4dba, { 0xaa,0x86,0x46,0x2d,0xd6,0x1e,0x31,0xa3 } };

static void test_p2_web_mshtml_classes(void)
{
    /* mshtml.dll DllGetClassObject + HtmlDocClassFactory */
    HMODULE hMsh = LoadLibraryA("mshtml.dll");
    CHECK(hMsh != NULL, "LoadLibrary(mshtml.dll)");
    if (hMsh) {
        fn_DllGetClassObject gco = (fn_DllGetClassObject)(void *)GetProcAddress(hMsh, "DllGetClassObject");
        CHECK(gco != NULL, "mshtml DllGetClassObject");
        if (gco) {
            CHECK(gco(&CLSID_HTMLDocument_t, &IID_IClassFactory, NULL) == E_INVALIDARG, "mshtml GCO NULL");
            CHECK(gco(&CLSID_HTMLDocument_t, &IID_IClassFactory, g_ro_out) == E_INVALIDARG, "mshtml GCO RO");
            CHECK(gco(&CLSID_HTMLDocument_t, &IID_IClassFactory, g_na_out) == E_INVALIDARG, "mshtml GCO NA");

            IClassFactory *cf = NULL;
            HRESULT hr = gco(&CLSID_HTMLDocument_t, &IID_IClassFactory, (void **)&cf);
            CHECK(hr == S_OK && cf != NULL, "mshtml GCO RW hr=0x%08lx", (unsigned long)hr);
            if (SUCCEEDED(hr) && cf) {
                check_qi_fault_safe("HtmlDoc CF", (IUnknown *)cf, &IID_IClassFactory);
                CHECK(cf->lpVtbl->CreateInstance(cf, NULL, &IID_IHTMLDocument2_t, NULL) == E_POINTER, "HtmlDoc CF CreateInstance NULL");
                CHECK(cf->lpVtbl->CreateInstance(cf, NULL, &IID_IHTMLDocument2_t, g_ro_out) == E_POINTER, "HtmlDoc CF CreateInstance RO");
                CHECK(cf->lpVtbl->CreateInstance(cf, NULL, &IID_IHTMLDocument2_t, g_na_out) == E_POINTER, "HtmlDoc CF CreateInstance NA");

                IUnknown *doc = NULL;
                hr = cf->lpVtbl->CreateInstance(cf, NULL, &IID_IHTMLDocument2_t, (void **)&doc);
                CHECK(hr == S_OK && doc != NULL, "HtmlDoc CreateInstance hr=0x%08lx", (unsigned long)hr);
                if (SUCCEEDED(hr) && doc) {
                    check_qi_fault_safe("HtmlDoc IUnknown", doc, &IID_IUnknown);
                    check_qi_fault_safe("HtmlDoc IHTMLDocument2", doc, &IID_IHTMLDocument2_t);
                    check_qi_fault_safe("HtmlDoc ICPC", doc, &IID_IConnectionPointContainer_t);

                    IUnknown *cpc = NULL;
                    hr = doc->lpVtbl->QueryInterface(doc, &IID_IConnectionPointContainer_t, (void **)&cpc);
                    CHECK(hr == S_OK && cpc != NULL, "HtmlDoc QI ICPC");
                    if (SUCCEEDED(hr) && cpc) {
                        void **cv = *(void ***)cpc;
                        fn_FindCP find_cp = (fn_FindCP)cv[4];
                        ULONG cbase = peek_refcount(doc);
                        CHECK(find_cp(cpc, &IID_IDispatch, NULL) == E_POINTER, "HtmlDoc FindCP NULL");
                        CHECK(find_cp(cpc, &IID_IDispatch, g_ro_out) == E_POINTER, "HtmlDoc FindCP RO");
                        CHECK(find_cp(cpc, &IID_IDispatch, g_na_out) == E_POINTER, "HtmlDoc FindCP NA");
                        CHECK(peek_refcount(doc) == cbase, "HtmlDoc FindCP ref leak");

                        IUnknown *cp = NULL;
                        CHECK(find_cp(cpc, &IID_IDispatch, (void **)&cp) == S_OK && cp != NULL, "HtmlDoc FindCP RW");
                        if (cp) {
                            void **pv = *(void ***)cp;
                            fn_GetCPC get_cpc = (fn_GetCPC)pv[4];
                            ULONG pbase = peek_refcount(doc);
                            CHECK(get_cpc(cp, g_ro_out) == E_POINTER, "HtmlDoc CP::GetCPC RO");
                            CHECK(get_cpc(cp, g_na_out) == E_POINTER, "HtmlDoc CP::GetCPC NA");
                            CHECK(peek_refcount(doc) == pbase, "HtmlDoc CP::GetCPC ref leak");
                            cp->lpVtbl->Release(cp);
                        }
                        cpc->lpVtbl->Release(cpc);
                    }
                    CHECK(doc->lpVtbl->Release(doc) == 0, "HtmlDoc final release != 0");
                }
                CHECK(cf->lpVtbl->Release(cf) == 0, "HtmlDoc CF final release != 0");
            }
        }
    }

    /* HTMLLoadOptions, ImgCtx, PersistentZoneIdentifier */
    const CLSID *clsids[] = { &CLSID_HTMLLoadOptions_t, &CLSID_IImgCtx_t, &CLSID_ZoneIdentifier_t };
    const char  *names[]  = { "HTMLLoadOptions", "IImgCtx", "PersistentZoneIdentifier" };
    for (int i = 0; i < 3; i++) {
        IUnknown *obj = NULL;
        HRESULT hr = CoCreateInstance(clsids[i], NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&obj);
        CHECK(hr == S_OK && obj != NULL, "CoCreateInstance(%s) hr=0x%08lx", names[i], (unsigned long)hr);
        if (SUCCEEDED(hr) && obj) {
            check_qi_fault_safe(names[i], obj, &IID_IUnknown);
            CHECK(obj->lpVtbl->Release(obj) == 0, "%s final release != 0", names[i]);
        }
    }
}

int main(void)
{
    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    void *na_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(ro_page != NULL && na_page != NULL, "VirtualAlloc ro/na pages");
    if (!ro_page || !na_page) return 1;
    *(void **)ro_page = (void *)(uintptr_t)0xCAFEBABEu;
    DWORD old_prot = 0;
    CHECK(VirtualProtect(ro_page, 4096, PAGE_READONLY, &old_prot), "VirtualProtect RO");
    g_ro_out = (void **)ro_page;
    g_na_out = (void **)na_page;

    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%08lx", (unsigned long)hr);

    test_dshow_classes();
    test_p2_web_ifaces();
    test_p2_web_mshtml_classes();

    CHECK(*(void **)ro_page == (void *)(uintptr_t)0xCAFEBABEu, "RO page untouched");

    CoUninitialize();
    VirtualFree(ro_page, 0, MEM_RELEASE);
    VirtualFree(na_page, 0, MEM_RELEASE);

    if (g_fail) {
        fprintf(stderr, "TEST_H85_P3_COM4_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H85_P3_COM4_1440 OK\n");
    return 0;
}
