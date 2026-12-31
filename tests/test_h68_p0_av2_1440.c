/*
 * Focused dual-arch regression test for Hunt 68 P0/P1/P2 (w1440-h68-p0-av2):
 *   - H68-AV-02 (P0): zero-probe locked guest derefs/writes & post-alloc/post-AddRef raw writes
 *     in msxml, mfplat, comdlg, d2d1_target, powrprof, prntvpt, propsys, avifil32, msctf,
 *     d3drm, dmusic (verifying bad-pointer rejection, mid-callback unmap rollback, and refcount
 *     preservation under concurrent VirtualProtect flips).
 *   - H68-AV-03 (P1) + H68-AV-01 (P0 in netapi32): menu.cpp mii_prep single-pass peek,
 *     netapi32 NetShareAdd / NetLocalGroupSetInfo / NetLocalGroupAdd struct peek, parm_err poke,
 *     and locked container OOM guards.
 *   - H68-LIM-01 (P2): removed non-spec caps in menu (>65536 chars), netapi32 (>4096 chars),
 *     credui (>1024 chars), shcore (>4096 feature IDs), actctx (>4096 <supportedOS> elements).
 */
#define COBJMACROS
#define CINTERFACE
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <initguid.h>
#include <objbase.h>
#include <ocidl.h>
#include <msxml6.h>
#include <d2d1.h>
#include <d2d1_1.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

static void *g_ro_page = NULL;
static void *g_na_page = NULL;

typedef struct {
    void *page;
    volatile LONG stop;
    volatile LONG pause;
    volatile LONG paused;
} FlipArg;

static DWORD WINAPI flip_prot_thread(void *arg)
{
    FlipArg *fa = (FlipArg *)arg;
    DWORD oldp = 0;
    int iter = 0;
    while (!InterlockedCompareExchange(&fa->stop, 0, 0)) {
        if (InterlockedCompareExchange(&fa->pause, 0, 0)) {
            VirtualProtect(fa->page, 4096, PAGE_READWRITE, &oldp);
            InterlockedExchange(&fa->paused, 1);
            while (InterlockedCompareExchange(&fa->pause, 0, 0) && !InterlockedCompareExchange(&fa->stop, 0, 0))
                SwitchToThread();
            InterlockedExchange(&fa->paused, 0);
            continue;
        }
        VirtualProtect(fa->page, 4096, (iter++ & 1) ? PAGE_READWRITE : PAGE_NOACCESS, &oldp);
    }
    VirtualProtect(fa->page, 4096, PAGE_READWRITE, &oldp);
    return 0;
}

static void flip_pause(FlipArg *fa)
{
    InterlockedExchange(&fa->pause, 1);
    while (!InterlockedCompareExchange(&fa->paused, 0, 0)) SwitchToThread();
}

static void flip_resume(FlipArg *fa)
{
    InterlockedExchange(&fa->pause, 0);
}

/* Stress QI on any IUnknown with flip_page + RO/NA pointers and verify exact refcount rollback. */
static void stress_qi_rollback(IUnknown *unk, const GUID *iid, FlipArg *fa, void *flip_page, const char *label)
{
    void *out = NULL;
    HRESULT hr;

    /* Bad IID & bad out pointer */
    hr = IUnknown_QueryInterface(unk, (const GUID *)g_na_page, &out);
    CHECK(FAILED(hr), "%s: QI(NA iid) failed hr=0x%lx", label, (unsigned long)hr);
    hr = IUnknown_QueryInterface(unk, iid, (void **)g_ro_page);
    CHECK(FAILED(hr), "%s: QI(RO out) failed hr=0x%lx", label, (unsigned long)hr);
    hr = IUnknown_QueryInterface(unk, iid, (void **)g_na_page);
    CHECK(FAILED(hr), "%s: QI(NA out) failed hr=0x%lx", label, (unsigned long)hr);

    /* Measure baseline refcount via AddRef+Release */
    ULONG before = IUnknown_AddRef(unk) - 1;
    IUnknown_Release(unk);

    /* Concurrent VirtualProtect flip on both out pointer and riid pointer */
    memcpy((BYTE *)flip_page + 64, iid, sizeof(GUID));
    flip_resume(fa);
    for (int i = 0; i < 400; i++) {
        hr = IUnknown_QueryInterface(unk, (i & 1) ? iid : (const GUID *)((BYTE *)flip_page + 64), (void **)flip_page);
        if (hr == S_OK) {
            void *got = NULL;
            flip_pause(fa);
            got = *(void **)flip_page;
            *(void **)flip_page = NULL;
            flip_resume(fa);
            if (got) IUnknown_Release((IUnknown *)got);
        }
    }
    flip_pause(fa);

    ULONG after = IUnknown_AddRef(unk) - 1;
    IUnknown_Release(unk);
    CHECK(after == before, "%s: refcount leak after QI flip stress (before=%lu after=%lu)",
          label, (unsigned long)before, (unsigned long)after);
}

/* ---- 1. MSXML6 (H68-AV-02) ---- */
static void test_msxml(FlipArg *fa, void *flip_page)
{
    static const GUID kCLSID_DOMDocument60 = { 0x88d96a05, 0xf192, 0x11d4, { 0xa6, 0x5f, 0x00, 0x40, 0x96, 0x32, 0x51, 0xe5 } };
    IXMLDOMDocument2 *doc = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_DOMDocument60, NULL, CLSCTX_INPROC_SERVER, &IID_IXMLDOMDocument2, (void **)&doc);
    CHECK(hr == S_OK && doc != NULL, "CoCreateInstance(DOMDocument60) hr=0x%lx", (unsigned long)hr);
    if (!doc) return;

    BSTR xml = SysAllocString(L"<root><a id=\"1\">hello world</a></root>");
    VARIANT_BOOL ok = VARIANT_FALSE;
    hr = IXMLDOMDocument2_loadXML(doc, xml, &ok);
    SysFreeString(xml);
    CHECK(hr == S_OK && ok == VARIANT_TRUE, "loadXML hr=0x%lx ok=%d", (unsigned long)hr, (int)ok);

    /* Zero-probe locked writes & bad BSTRs */
    CHECK(FAILED(IXMLDOMDocument2_hasChildNodes(doc, (VARIANT_BOOL *)g_na_page)), "hasChildNodes(NA)");
    CHECK(FAILED(IXMLDOMDocument2_hasChildNodes(doc, (VARIANT_BOOL *)g_ro_page)), "hasChildNodes(RO)");
    CHECK(FAILED(IXMLDOMDocument2_cloneNode(doc, VARIANT_TRUE, (IXMLDOMNode **)g_na_page)), "cloneNode(NA)");
    CHECK(FAILED(IXMLDOMDocument2_get_doctype(doc, (IXMLDOMDocumentType **)g_na_page)), "get_doctype(NA)");
    CHECK(FAILED(IXMLDOMDocument2_get_documentElement(doc, (IXMLDOMElement **)g_na_page)), "get_documentElement(NA)");

    BSTR expr = SysAllocString(L"//a");
    IXMLDOMNodeList *nl = NULL;
    IXMLDOMNode *n = NULL;
    CHECK(FAILED(IXMLDOMDocument2_selectNodes(doc, (BSTR)g_na_page, &nl)), "selectNodes(NA expr)");
    CHECK(FAILED(IXMLDOMDocument2_selectNodes(doc, expr, (IXMLDOMNodeList **)g_na_page)), "selectNodes(NA out)");
    CHECK(FAILED(IXMLDOMDocument2_selectSingleNode(doc, (BSTR)g_na_page, &n)), "selectSingleNode(NA expr)");
    CHECK(FAILED(IXMLDOMDocument2_selectSingleNode(doc, expr, (IXMLDOMNode **)g_na_page)), "selectSingleNode(NA out)");
    CHECK(FAILED(IXMLDOMDocument2_getElementsByTagName(doc, (BSTR)g_na_page, &nl)), "getElementsByTagName(NA name)");
    CHECK(FAILED(IXMLDOMDocument2_getElementsByTagName(doc, expr, (IXMLDOMNodeList **)g_na_page)), "getElementsByTagName(NA out)");

    /* Text::splitText + NodeList::clone + Element::getAttributeNode/setAttributeNode + AttrMap + Document::create* */
    BSTR el_nm = SysAllocString(L"x");
    CHECK(FAILED(IXMLDOMDocument2_createElement(doc, el_nm, (IXMLDOMElement **)g_na_page)), "createElement(NA)");
    CHECK(FAILED(IXMLDOMDocument2_createTextNode(doc, el_nm, (IXMLDOMText **)g_na_page)), "createTextNode(NA)");
    CHECK(FAILED(IXMLDOMDocument2_createComment(doc, el_nm, (IXMLDOMComment **)g_na_page)), "createComment(NA)");
    CHECK(FAILED(IXMLDOMDocument2_createAttribute(doc, el_nm, (IXMLDOMAttribute **)g_na_page)), "createAttribute(NA)");
    SysFreeString(el_nm);

    IXMLDOMElement *root = NULL;
    CHECK(IXMLDOMDocument2_get_documentElement(doc, &root) == S_OK && root != NULL, "get_documentElement valid");
    if (root) {
        CHECK(FAILED(IXMLDOMElement_put_text(root, (BSTR)g_na_page)), "put_text(NA)");
        IXMLDOMAttribute *aout = NULL;
        CHECK(FAILED(IXMLDOMElement_getAttributeNode(root, (BSTR)g_na_page, &aout)), "getAttributeNode(NA name)");
        BSTR aname = SysAllocString(L"k");
        CHECK(FAILED(IXMLDOMElement_getAttributeNode(root, aname, (IXMLDOMAttribute **)g_na_page)), "getAttributeNode(NA out)");
        IXMLDOMAttribute *new_attr = NULL;
        if (IXMLDOMDocument2_createAttribute(doc, aname, &new_attr) == S_OK && new_attr) {
            CHECK(FAILED(IXMLDOMElement_setAttributeNode(root, new_attr, (IXMLDOMAttribute **)g_na_page)), "setAttributeNode(NA out)");
            IXMLDOMAttribute_Release(new_attr);
        }
        SysFreeString(aname);

        IXMLDOMNode *a_node = NULL;
        if (IXMLDOMElement_get_firstChild(root, &a_node) == S_OK && a_node) {
            IXMLDOMNamedNodeMap *attrs = NULL;
            if (IXMLDOMNode_get_attributes(a_node, &attrs) == S_OK && attrs) {
                CHECK(FAILED(IXMLDOMNamedNodeMap_get_item(attrs, -1, (IXMLDOMNode **)g_na_page)), "AttrMap::get_item(-1, NA)");
                CHECK(FAILED(IXMLDOMNamedNodeMap_get_item(attrs, 99, (IXMLDOMNode **)g_na_page)), "AttrMap::get_item(99, NA)");
                CHECK(FAILED(IXMLDOMNamedNodeMap_nextNode(attrs, (IXMLDOMNode **)g_na_page)), "AttrMap::nextNode(NA)");
                CHECK(FAILED(IXMLDOMNamedNodeMap_get_length(attrs, (LONG *)g_na_page)), "AttrMap::get_length(NA)");
                IXMLDOMNamedNodeMap_Release(attrs);
            }
            IXMLDOMNode *t_node = NULL;
            if (IXMLDOMNode_get_firstChild(a_node, &t_node) == S_OK && t_node) {
                IXMLDOMText *txt = NULL;
                if (IUnknown_QueryInterface((IUnknown *)t_node, &IID_IXMLDOMText, (void **)&txt) == S_OK && txt) {
                    CHECK(FAILED(IXMLDOMText_splitText(txt, 5, (IXMLDOMText **)g_na_page)), "splitText(NA)");
                    IXMLDOMText_Release(txt);
                }
                IXMLDOMNode_Release(t_node);
            }
            IXMLDOMNode_Release(a_node);
        }
        IXMLDOMElement_Release(root);
    }

    if (IXMLDOMDocument2_selectNodes(doc, expr, &nl) == S_OK && nl) {
        IXMLDOMSelection *sel = NULL;
        if (IUnknown_QueryInterface((IUnknown *)nl, &IID_IXMLDOMSelection, (void **)&sel) == S_OK && sel) {
            CHECK(FAILED(IXMLDOMSelection_clone(sel, (IXMLDOMSelection **)g_na_page)), "NodeList::clone(NA)");
            IXMLDOMSelection *cloned = NULL;
            CHECK(IXMLDOMSelection_clone(sel, &cloned) == S_OK && cloned != NULL, "NodeList::clone valid");
            if (cloned) IXMLDOMSelection_Release(cloned);
            IXMLDOMSelection_Release(sel);
        }
        IXMLDOMNodeList_Release(nl);
    }

    /* Concurrent flip-page stress on cloneNode / selectNodes / selectSingleNode / get_documentElement */
    flip_resume(fa);
    for (int i = 0; i < 150; i++) {
        if (IXMLDOMDocument2_get_documentElement(doc, (IXMLDOMElement **)flip_page) == S_OK) {
            flip_pause(fa);
            IXMLDOMElement *e = *(IXMLDOMElement **)flip_page;
            *(IXMLDOMElement **)flip_page = NULL;
            flip_resume(fa);
            if (e) IXMLDOMElement_Release(e);
        }
        if (IXMLDOMDocument2_selectSingleNode(doc, expr, (IXMLDOMNode **)flip_page) == S_OK) {
            flip_pause(fa);
            IXMLDOMNode *sn = *(IXMLDOMNode **)flip_page;
            *(IXMLDOMNode **)flip_page = NULL;
            flip_resume(fa);
            if (sn) IXMLDOMNode_Release(sn);
        }
    }
    flip_pause(fa);

    SysFreeString(expr);
    IXMLDOMDocument2_Release(doc);
}

/* ---- 2. MFPlat SubBuffer & Sample QI (H68-AV-02) ---- */
static void test_mfplat(FlipArg *fa, void *flip_page)
{
    HMODULE h = LoadLibraryA("mfplat.dll");
    CHECK(h != NULL, "LoadLibraryA(mfplat.dll)");
    if (!h) return;

    typedef HRESULT (WINAPI *fn_create_buf_t)(DWORD, IUnknown **);
    typedef HRESULT (WINAPI *fn_wrap_buf_t)(IUnknown *, DWORD, DWORD, IUnknown **);
    typedef HRESULT (WINAPI *fn_create_sample_t)(IUnknown **);
    fn_create_buf_t pCreateBuf = (fn_create_buf_t)(void *)GetProcAddress(h, "MFCreateMemoryBuffer");
    fn_wrap_buf_t pWrapBuf = (fn_wrap_buf_t)(void *)GetProcAddress(h, "MFCreateMediaBufferWrapper");
    fn_create_sample_t pCreateSample = (fn_create_sample_t)(void *)GetProcAddress(h, "MFCreateSample");
    CHECK(pCreateBuf && pWrapBuf && pCreateSample, "mfplat exports resolved");
    if (!pCreateBuf || !pWrapBuf || !pCreateSample) return;

    static const GUID kIID_IMFMediaBuffer = { 0x045fa593, 0x8799, 0x42b8, { 0xbc, 0x8d, 0x89, 0x68, 0xc6, 0x45, 0x35, 0x07 } };
    static const GUID kIID_IMFSample = { 0xc40a00f2, 0xb93a, 0x4d80, { 0xae, 0x8c, 0x5a, 0x1c, 0x63, 0x4f, 0x58, 0xe4 } };

    IUnknown *buf = NULL, *sub = NULL, *sample = NULL;
    CHECK(pCreateBuf(64, &buf) == S_OK && buf != NULL, "MFCreateMemoryBuffer");
    if (buf) {
        /* IMFMediaBuffer::SetCurrentLength is vtable slot 6 */
        typedef HRESULT (WINAPI *fn_setlen_t)(IUnknown *, DWORD);
        HRESULT lhr = ((fn_setlen_t)(*(void ***)buf)[6])(buf, 64);
        CHECK(lhr == S_OK, "IMFMediaBuffer::SetCurrentLength hr=0x%lx", (unsigned long)lhr);
        CHECK(pWrapBuf(buf, 0, 32, &sub) == S_OK && sub != NULL, "MFCreateMediaBufferWrapper");
        if (sub) {
            stress_qi_rollback(sub, &kIID_IMFMediaBuffer, fa, flip_page, "mfplat.SubBuffer");
            CHECK(IUnknown_Release(sub) == 0, "SubBuffer final Release == 0");
        }
        IUnknown_Release(buf);
    }
    CHECK(pCreateSample(&sample) == S_OK && sample != NULL, "MFCreateSample");
    if (sample) {
        void *tmp_o = NULL;
        CHECK(IUnknown_QueryInterface(sample, (const GUID *)g_na_page, &tmp_o) == E_INVALIDARG, "mfplat.Sample QI(NA iid) == E_INVALIDARG");
        stress_qi_rollback(sample, &kIID_IMFSample, fa, flip_page, "mfplat.Sample");
        CHECK(IUnknown_Release(sample) == 0, "Sample final Release == 0");
    }
}

/* ---- 3. Comdlg IFileOpenDialog QI (H68-AV-02) ---- */
static void test_comdlg(FlipArg *fa, void *flip_page)
{
    static const GUID kCLSID_FileOpenDialog = { 0xdc1c5a9c, 0xe88a, 0x4dde, { 0xa5, 0xa1, 0x60, 0xf8, 0x2a, 0x20, 0xae, 0xf7 } };
    static const GUID kIID_IFileOpenDialog = { 0xd57c7288, 0xd4ad, 0x4768, { 0xbe, 0x02, 0x9d, 0x96, 0x95, 0x32, 0xd9, 0x60 } };
    static const GUID kIID_IFileDialog2 = { 0x61744fc7, 0x85b5, 0x4791, { 0xa9, 0xb0, 0x27, 0x22, 0x76, 0x30, 0x9b, 0x13 } };
    static const GUID kIID_IFileDialogCustomize = { 0xe6fdd21a, 0x163f, 0x4975, { 0x9c, 0x8c, 0xa6, 0x9f, 0x1b, 0xa3, 0x70, 0x34 } };

    IUnknown *fd = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_FileOpenDialog, NULL, CLSCTX_INPROC_SERVER, &kIID_IFileOpenDialog, (void **)&fd);
    CHECK(hr == S_OK && fd != NULL, "CoCreateInstance(FileOpenDialog) hr=0x%lx", (unsigned long)hr);
    if (!fd) return;

    void *tmp_o = NULL;
    CHECK(IUnknown_QueryInterface(fd, (const GUID *)g_na_page, &tmp_o) == E_INVALIDARG, "comdlg.FileDialog QI(NA iid) == E_INVALIDARG");
    stress_qi_rollback(fd, &kIID_IFileDialog2, fa, flip_page, "comdlg.FileDialog2");
    stress_qi_rollback(fd, &kIID_IFileDialogCustomize, fa, flip_page, "comdlg.FileDialogCustomize");
    CHECK(IUnknown_Release(fd) == 0, "FileOpenDialog final Release == 0");
}

/* ---- 4. D2D1 DCTearOff / ContextObj QI (H68-AV-02) ---- */
static void test_d2d1(FlipArg *fa, void *flip_page)
{
    HMODULE h = LoadLibraryA("d2d1.dll");
    CHECK(h != NULL, "LoadLibraryA(d2d1.dll)");
    if (!h) return;

    typedef HRESULT (WINAPI *fn_create_t)(D2D1_FACTORY_TYPE, REFIID, const D2D1_FACTORY_OPTIONS *, void **);
    fn_create_t pCreate = (fn_create_t)(void *)GetProcAddress(h, "D2D1CreateFactory");
    CHECK(pCreate != NULL, "D2D1CreateFactory resolved");
    if (!pCreate) return;

    ID2D1Factory *fac = NULL;
    HRESULT hr = pCreate(D2D1_FACTORY_TYPE_MULTI_THREADED, &IID_ID2D1Factory, NULL, (void **)&fac);
    CHECK(hr == S_OK && fac != NULL, "D2D1CreateFactory hr=0x%lx", (unsigned long)hr);
    if (!fac) return;

    stress_qi_rollback((IUnknown *)fac, &IID_ID2D1Factory1, fa, flip_page, "d2d1.Factory");

    D2D1_RENDER_TARGET_PROPERTIES props;
    memset(&props, 0, sizeof(props));
    props.type = D2D1_RENDER_TARGET_TYPE_DEFAULT;
    props.pixelFormat.format = DXGI_FORMAT_B8G8R8A8_UNORM;
    props.pixelFormat.alphaMode = D2D1_ALPHA_MODE_IGNORE;
    ID2D1DCRenderTarget *dcrt = NULL;
    hr = fac->lpVtbl->CreateDCRenderTarget(fac, &props, &dcrt);
    if (hr == S_OK && dcrt) {
        IUnknown *dc = NULL;
        hr = IUnknown_QueryInterface((IUnknown *)dcrt, &IID_ID2D1DeviceContext, (void **)&dc);
        CHECK(hr == S_OK && dc != NULL, "QI(ID2D1DeviceContext) hr=0x%lx", (unsigned long)hr);
        if (dc) {
            stress_qi_rollback(dc, &IID_ID2D1DeviceContext, fa, flip_page, "d2d1.DCTearOff");
            CHECK(IUnknown_Release(dc) == 0, "DCTearOff final Release == 0");
        }
        IUnknown_Release((IUnknown *)dcrt);
    }
    IUnknown_Release((IUnknown *)fac);
}

/* ---- 5. Powrprof PowerGetActiveScheme (H68-AV-02) ---- */
static void test_powrprof(FlipArg *fa, void *flip_page)
{
    HMODULE h = LoadLibraryA("powrprof.dll");
    CHECK(h != NULL, "LoadLibraryA(powrprof.dll)");
    if (!h) return;

    typedef DWORD (WINAPI *fn_get_t)(HKEY, GUID **);
    fn_get_t pGet = (fn_get_t)(void *)GetProcAddress(h, "PowerGetActiveScheme");
    CHECK(pGet != NULL, "PowerGetActiveScheme resolved");
    if (!pGet) return;

    CHECK(pGet(NULL, (GUID **)g_ro_page) == ERROR_INVALID_PARAMETER, "PowerGetActiveScheme(RO)");
    CHECK(pGet(NULL, (GUID **)g_na_page) == ERROR_INVALID_PARAMETER, "PowerGetActiveScheme(NA)");

    flip_resume(fa);
    for (int i = 0; i < 300; i++) {
        DWORD rc = pGet(NULL, (GUID **)flip_page);
        if (rc == ERROR_SUCCESS) {
            flip_pause(fa);
            GUID *g = *(GUID **)flip_page;
            *(GUID **)flip_page = NULL;
            flip_resume(fa);
            if (g) LocalFree(g);
        }
    }
    flip_pause(fa);
}

/* ---- 6. Prntvpt mid-callback unmap rollback (H68-AV-02) ---- */
typedef struct {
    const IStreamVtbl *lpVtbl;
    LONG refs;
    void *target_page;
    const char *xml;
    size_t len;
    size_t pos;
} FlipStream;

static HRESULT WINAPI fs_qi(IStream *s, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IStream) || IsEqualIID(iid, &IID_ISequentialStream)) {
        IUnknown_AddRef((IUnknown *)s);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI fs_addref(IStream *s) { return (ULONG)InterlockedIncrement(&((FlipStream *)s)->refs); }
static ULONG WINAPI fs_release(IStream *s) { return (ULONG)InterlockedDecrement(&((FlipStream *)s)->refs); }
static HRESULT WINAPI fs_read(IStream *s, void *pv, ULONG cb, ULONG *pcbRead)
{
    FlipStream *fs = (FlipStream *)s;
    size_t rem = fs->pos < fs->len ? fs->len - fs->pos : 0;
    ULONG take = (ULONG)(rem < cb ? rem : cb);
    if (take) { memcpy(pv, fs->xml + fs->pos, take); fs->pos += take; }
    if (pcbRead) *pcbRead = take;
    if (fs->target_page) {
        DWORD oldp = 0;
        VirtualProtect(fs->target_page, 4096, PAGE_NOACCESS, &oldp);
    }
    return take ? S_OK : S_FALSE;
}
static HRESULT WINAPI fs_write(IStream *s, const void *pv, ULONG cb, ULONG *pcbWritten) { (void)s; (void)pv; (void)cb; (void)pcbWritten; return E_NOTIMPL; }
static HRESULT WINAPI fs_seek(IStream *s, LARGE_INTEGER dlibMove, DWORD dwOrigin, ULARGE_INTEGER *plibNewPosition)
{
    FlipStream *fs = (FlipStream *)s;
    if (dwOrigin == STREAM_SEEK_SET) fs->pos = (size_t)dlibMove.QuadPart;
    if (plibNewPosition) plibNewPosition->QuadPart = fs->pos;
    return S_OK;
}
static HRESULT WINAPI fs_setsize(IStream *s, ULARGE_INTEGER sz) { (void)s; (void)sz; return E_NOTIMPL; }
static HRESULT WINAPI fs_copyto(IStream *s, IStream *p, ULARGE_INTEGER cb, ULARGE_INTEGER *r, ULARGE_INTEGER *w) { (void)s; (void)p; (void)cb; (void)r; (void)w; return E_NOTIMPL; }
static HRESULT WINAPI fs_commit(IStream *s, DWORD f) { (void)s; (void)f; return S_OK; }
static HRESULT WINAPI fs_revert(IStream *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI fs_lock(IStream *s, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD c) { (void)s; (void)a; (void)b; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI fs_unlock(IStream *s, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD c) { (void)s; (void)a; (void)b; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI fs_stat(IStream *s, STATSTG *st, DWORD f) { (void)f; memset(st, 0, sizeof(*st)); st->cbSize.QuadPart = ((FlipStream *)s)->len; return S_OK; }
static HRESULT WINAPI fs_clone(IStream *s, IStream **pp) { (void)s; (void)pp; return E_NOTIMPL; }

static const IStreamVtbl kFlipStreamVtbl = {
    fs_qi, fs_addref, fs_release, fs_read, fs_write, fs_seek, fs_setsize,
    fs_copyto, fs_commit, fs_revert, fs_lock, fs_unlock, fs_stat, fs_clone
};

static void test_prntvpt(void)
{
    HMODULE h = LoadLibraryA("prntvpt.dll");
    CHECK(h != NULL, "LoadLibraryA(prntvpt.dll)");
    if (!h) return;

    typedef HRESULT (WINAPI *fn_open_t)(const WCHAR *, DWORD, void **);
    typedef HRESULT (WINAPI *fn_close_t)(void *);
    typedef HRESULT (WINAPI *fn_conv_t)(void *, IStream *, DWORD, DWORD, ULONG *, void **, BSTR *);
    typedef HRESULT (WINAPI *fn_def_thunk_t)(void *, BYTE **, INT *);
    fn_open_t pOpen = (fn_open_t)(void *)GetProcAddress(h, "PTOpenProvider");
    fn_close_t pClose = (fn_close_t)(void *)GetProcAddress(h, "PTCloseProvider");
    fn_conv_t pConv = (fn_conv_t)(void *)GetProcAddress(h, "PTConvertPrintTicketToDevMode");
    fn_def_thunk_t pDef = (fn_def_thunk_t)(void *)GetProcAddress(h, "GetDeviceDefaultPrintTicketThunk");
    CHECK(pOpen && pClose && pConv && pDef, "prntvpt exports resolved");
    if (!pOpen || !pClose || !pConv || !pDef) return;

    /* Find any available printer or default "Microsoft Print to PDF" */
    void *prov = NULL;
    HRESULT hr = pOpen(L"Microsoft Print to PDF", 1, &prov);
    if (hr != S_OK || !prov) return;

    void *cb_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(cb_page != NULL, "VirtualAlloc prntvpt cb_page");
    if (cb_page) {
        static const char kTicketXml[] =
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
            "<psf:PrintTicket xmlns:psf=\"http://schemas.microsoft.com/windows/2003/08/printing/printschemaframework\""
            " version=\"1\"/>";
        FlipStream fs;
        fs.lpVtbl = &kFlipStreamVtbl;
        fs.refs = 1;
        fs.target_page = cb_page;
        fs.xml = kTicketXml;
        fs.len = sizeof(kTicketXml) - 1;
        fs.pos = 0;

        ULONG cb_dm = 0;
        hr = pConv(prov, (IStream *)&fs, 0, 2, &cb_dm, (void **)cb_page, NULL);
        CHECK(hr == E_POINTER, "PTConvertPrintTicketToDevMode mid-Read unmap hr=0x%lx", (unsigned long)hr);
        CHECK(cb_dm == 0, "PTConvertPrintTicketToDevMode rolled back cb_dm=%lu", (unsigned long)cb_dm);
        VirtualFree(cb_page, 0, MEM_RELEASE);
    }

    INT len = 0;
    CHECK(FAILED(pDef(prov, (BYTE **)g_ro_page, &len)), "GetDeviceDefaultPrintTicketThunk(RO)");
    pClose(prov);
}

/* ---- 7. Propsys PSPropertyBag_ReadStrAlloc mid-callback unmap rollback (H68-AV-02) ---- */
typedef struct {
    const IPropertyBagVtbl *lpVtbl;
    LONG refs;
    void *target_page;
    int bad_bstr;
} FlipBag;

static HRESULT WINAPI fb_qi(IPropertyBag *b, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IPropertyBag)) {
        IUnknown_AddRef((IUnknown *)b);
        *out = b;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI fb_addref(IPropertyBag *b) { return (ULONG)InterlockedIncrement(&((FlipBag *)b)->refs); }
static ULONG WINAPI fb_release(IPropertyBag *b) { return (ULONG)InterlockedDecrement(&((FlipBag *)b)->refs); }
static HRESULT WINAPI fb_read(IPropertyBag *b, LPCOLESTR name, VARIANT *v, IErrorLog *log)
{
    (void)name; (void)log;
    FlipBag *fb = (FlipBag *)b;
    v->vt = VT_BSTR;
    if (fb->bad_bstr) {
        v->bstrVal = (BSTR)g_na_page;
    } else {
        v->bstrVal = SysAllocString(L"hello propsys");
    }
    if (fb->target_page) {
        DWORD oldp = 0;
        VirtualProtect(fb->target_page, 4096, PAGE_NOACCESS, &oldp);
    }
    return S_OK;
}
static HRESULT WINAPI fb_write(IPropertyBag *b, LPCOLESTR name, VARIANT *v) { (void)b; (void)name; (void)v; return S_OK; }

static const IPropertyBagVtbl kFlipBagVtbl = { fb_qi, fb_addref, fb_release, fb_read, fb_write };

static void test_propsys(void)
{
    HMODULE h = LoadLibraryA("propsys.dll");
    CHECK(h != NULL, "LoadLibraryA(propsys.dll)");
    if (!h) return;

    typedef HRESULT (WINAPI *fn_read_alloc_t)(IPropertyBag *, const WCHAR *, WCHAR **);
    fn_read_alloc_t pRead = (fn_read_alloc_t)(void *)GetProcAddress(h, "PSPropertyBag_ReadStrAlloc");
    CHECK(pRead != NULL, "PSPropertyBag_ReadStrAlloc resolved");
    if (!pRead) return;

    void *pg = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(pg != NULL, "VirtualAlloc propsys page");
    if (pg) {
        FlipBag fb = { &kFlipBagVtbl, 1, pg, 0 };
        HRESULT hr = pRead((IPropertyBag *)&fb, L"Key", (WCHAR **)pg);
        CHECK(hr == E_POINTER, "PSPropertyBag_ReadStrAlloc mid-Read unmap hr=0x%lx", (unsigned long)hr);
        VirtualFree(pg, 0, MEM_RELEASE);
    }

    WCHAR *out = NULL;
    FlipBag fb_bad = { &kFlipBagVtbl, 1, NULL, 1 };
    HRESULT hr = pRead((IPropertyBag *)&fb_bad, L"Key", &out);
    CHECK(hr == E_POINTER && out == NULL, "PSPropertyBag_ReadStrAlloc bad BSTR hr=0x%lx", (unsigned long)hr);
}

/* ---- 8. avifil32, msctf, d3drm, dmusic QI rollback (H68-AV-02) ---- */
static void test_com_qi_subsystems(FlipArg *fa, void *flip_page)
{
    /* avifil32 */
    HMODULE h_avi = LoadLibraryA("avifil32.dll");
    if (h_avi) {
        typedef void (WINAPI *fn_avi_init_t)(void);
        typedef HRESULT (WINAPI *fn_edit_t)(IUnknown **, IUnknown *);
        fn_avi_init_t pInit = (fn_avi_init_t)(void *)GetProcAddress(h_avi, "AVIFileInit");
        fn_avi_init_t pExit = (fn_avi_init_t)(void *)GetProcAddress(h_avi, "AVIFileExit");
        fn_edit_t pCreateEdit = (fn_edit_t)(void *)GetProcAddress(h_avi, "CreateEditableStream");
        if (pInit && pExit && pCreateEdit) {
            pInit();
            IUnknown *es = NULL;
            if (pCreateEdit(&es, NULL) == S_OK && es) {
                static const GUID kIID_IAVIEditStream = { 0x00020024, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
                stress_qi_rollback(es, &kIID_IAVIEditStream, fa, flip_page, "avifil32.EditableStream");
                CHECK(IUnknown_Release(es) == 0, "EditableStream final Release == 0");
            }
            pExit();
        }
    }

    /* msctf */
    HMODULE h_ctf = LoadLibraryA("msctf.dll");
    if (h_ctf) {
        typedef HRESULT (WINAPI *fn_tf_t)(IUnknown **);
        typedef HRESULT (WINAPI *fn_gco_t)(const GUID *, const GUID *, void **);
        fn_tf_t pTF = (fn_tf_t)(void *)GetProcAddress(h_ctf, "TF_CreateThreadMgr");
        fn_gco_t pGCO = (fn_gco_t)(void *)GetProcAddress(h_ctf, "DllGetClassObject");
        if (pTF) {
            IUnknown *tm = NULL;
            if (pTF(&tm) == S_OK && tm) {
                static const GUID kIID_ITfSource = { 0x4ea48a35, 0x60ae, 0x446f, { 0x8f, 0xd6, 0xe6, 0xa8, 0xd8, 0x24, 0x59, 0xf7 } };
                void *tmp_o = NULL;
                CHECK(IUnknown_QueryInterface(tm, (const GUID *)g_na_page, &tmp_o) == E_INVALIDARG, "msctf.ThreadMgr QI(NA iid) == E_INVALIDARG");
                stress_qi_rollback(tm, &kIID_ITfSource, fa, flip_page, "msctf.ThreadMgr");
                IUnknown_Release(tm);
            }
        }
        if (pGCO) {
            static const GUID kCLSID_TF_ThreadMgr = { 0x529a9e6b, 0x6587, 0x4f23, { 0xab, 0x9e, 0x9c, 0x7d, 0x68, 0x3e, 0x3c, 0x50 } };
            IClassFactory *cf = NULL;
            if (pGCO(&kCLSID_TF_ThreadMgr, &IID_IClassFactory, (void **)&cf) == S_OK && cf) {
                CHECK(IClassFactory_CreateInstance(cf, NULL, &IID_IUnknown, (void **)g_ro_page) == E_POINTER, "msctf.CF CreateInstance(RO)");
                IClassFactory_Release(cf);
            }
        }
    }

    /* d3drm */
    HMODULE h_rm = LoadLibraryA("d3drm.dll");
    if (h_rm) {
        typedef HRESULT (WINAPI *fn_rm_t)(IUnknown **);
        fn_rm_t pRM = (fn_rm_t)(void *)GetProcAddress(h_rm, "Direct3DRMCreate");
        if (pRM) {
            IUnknown *rm = NULL;
            if (pRM(&rm) == S_OK && rm) {
                static const GUID kIID_IDirect3DRM2 = { 0x4516ecc8, 0x8f20, 0x11d0, { 0x9b, 0x6d, 0x00, 0x00, 0xc0, 0x78, 0x1b, 0xc3 } };
                stress_qi_rollback(rm, &kIID_IDirect3DRM2, fa, flip_page, "d3drm.Direct3DRM");
                CHECK(IUnknown_Release(rm) == 0, "Direct3DRM final Release == 0");
            }
        }
    }

    /* dmusic */
    static const GUID kCLSID_DirectMusicLoader = { 0xd2ac2892, 0xb39b, 0x11d1, { 0x87, 0x04, 0x00, 0x60, 0x08, 0x93, 0xb1, 0xbd } };
    static const GUID kIID_IDirectMusicLoader = { 0x2ffaaca2, 0x5dec, 0x11d1, { 0xa7, 0x53, 0x00, 0xdf, 0x04, 0xc0, 0x4e, 0x05 } };
    IUnknown *dm = NULL;
    if (CoCreateInstance(&kCLSID_DirectMusicLoader, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&dm) == S_OK && dm) {
        stress_qi_rollback(dm, &kIID_IDirectMusicLoader, fa, flip_page, "dmusic.Loader");
        CHECK(IUnknown_Release(dm) == 0, "DirectMusicLoader final Release == 0");
    }
}

/* ---- 9. Menu >65536 string + single-pass peek (H68-AV-03 + H68-LIM-01) ---- */
static void test_menu(FlipArg *fa, void *flip_page)
{
    HMENU m = CreateMenu();
    CHECK(m != NULL, "CreateMenu");
    if (!m) return;

    /* Bad pointer rejected with ERROR_NOACCESS */
    MENUITEMINFOW mii;
    memset(&mii, 0, sizeof(mii));
    mii.cbSize = sizeof(mii);
    mii.fMask = MIIM_ID | MIIM_STRING;
    mii.wID = 101;
    mii.dwTypeData = (WCHAR *)g_na_page;
    SetLastError(0);
    CHECK(!InsertMenuItemW(m, 0, TRUE, &mii) && GetLastError() == ERROR_NOACCESS,
          "InsertMenuItemW(NA) err=%lu", (unsigned long)GetLastError());

    /* >65536-char string (70000 WCHARs) succeeds and reads back completely */
    const size_t big_len = 70000;
    WCHAR *big_w = (WCHAR *)malloc((big_len + 1) * sizeof(WCHAR));
    WCHAR *got_w = (WCHAR *)malloc((big_len + 2) * sizeof(WCHAR));
    CHECK(big_w && got_w, "malloc big menu strings");
    if (big_w && got_w) {
        for (size_t i = 0; i < big_len; i++) big_w[i] = (WCHAR)(L'A' + (i % 26));
        big_w[big_len] = 0;
        mii.dwTypeData = big_w;
        CHECK(InsertMenuItemW(m, 0, TRUE, &mii), "InsertMenuItemW(70000 chars) err=%lu", (unsigned long)GetLastError());

        MENUITEMINFOW q;
        memset(&q, 0, sizeof(q));
        q.cbSize = sizeof(q);
        q.fMask = MIIM_STRING;
        q.dwTypeData = got_w;
        q.cch = (UINT)(big_len + 1);
        CHECK(GetMenuItemInfoW(m, 101, FALSE, &q), "GetMenuItemInfoW(70000 chars)");
        CHECK(q.cch == big_len && memcmp(got_w, big_w, big_len * sizeof(WCHAR)) == 0,
              "GetMenuItemInfoW roundtrip len=%u", (unsigned)q.cch);
    }
    free(big_w);
    free(got_w);

    /* ANSI >65536-byte string + bad pointer + flip-page stress */
    MENUITEMINFOA miia;
    memset(&miia, 0, sizeof(miia));
    miia.cbSize = sizeof(miia);
    miia.fMask = MIIM_ID | MIIM_STRING;
    miia.wID = 103;
    miia.dwTypeData = (char *)g_na_page;
    SetLastError(0);
    CHECK(!InsertMenuItemA(m, 0, TRUE, &miia) && GetLastError() == ERROR_NOACCESS,
          "InsertMenuItemA(NA) err=%lu", (unsigned long)GetLastError());
    char *big_a = (char *)malloc(big_len + 1);
    if (big_a) {
        memset(big_a, 'Z', big_len);
        big_a[big_len] = 0;
        miia.dwTypeData = big_a;
        CHECK(InsertMenuItemA(m, 0, TRUE, &miia), "InsertMenuItemA(70000 bytes) err=%lu", (unsigned long)GetLastError());
        free(big_a);
    }

    /* Concurrent flip-page stress on dwTypeData */
    memcpy(flip_page, L"HelloMenu", 10 * sizeof(WCHAR));
    mii.wID = 102;
    mii.dwTypeData = (WCHAR *)flip_page;
    flip_resume(fa);
    for (int i = 0; i < 200; i++) {
        (void)SetMenuItemInfoW(m, 101, FALSE, &mii);
    }
    flip_pause(fa);

    DestroyMenu(m);
}

/* ---- 10. Netapi32 H68-AV-01/03/LIM-01 ---- */
static void test_netapi32(FlipArg *fa, void *flip_page)
{
    HMODULE h = LoadLibraryA("netapi32.dll");
    CHECK(h != NULL, "LoadLibraryA(netapi32.dll)");
    if (!h) return;

    typedef struct {
        WCHAR *shi2_netname;
        DWORD  shi2_type;
        WCHAR *shi2_remark;
        DWORD  shi2_permissions;
        DWORD  shi2_max_uses;
        DWORD  shi2_current_uses;
        WCHAR *shi2_path;
        WCHAR *shi2_passwd;
    } SHARE_INFO_2_T;
    typedef struct {
        WCHAR *lgrpi1_name;
        WCHAR *lgrpi1_comment;
    } LOCALGROUP_INFO_1_T;

    typedef DWORD (WINAPI *fn_share_add_t)(const WCHAR *, DWORD, BYTE *, DWORD *);
    typedef DWORD (WINAPI *fn_share_del_t)(const WCHAR *, const WCHAR *, DWORD);
    typedef DWORD (WINAPI *fn_lg_add_t)(const WCHAR *, DWORD, BYTE *, DWORD *);
    typedef DWORD (WINAPI *fn_lg_set_t)(const WCHAR *, const WCHAR *, DWORD, BYTE *, DWORD *);
    typedef DWORD (WINAPI *fn_lg_del_t)(const WCHAR *, const WCHAR *);

    fn_share_add_t pShareAdd = (fn_share_add_t)(void *)GetProcAddress(h, "NetShareAdd");
    fn_share_del_t pShareDel = (fn_share_del_t)(void *)GetProcAddress(h, "NetShareDel");
    fn_lg_add_t pLgAdd = (fn_lg_add_t)(void *)GetProcAddress(h, "NetLocalGroupAdd");
    fn_lg_set_t pLgSet = (fn_lg_set_t)(void *)GetProcAddress(h, "NetLocalGroupSetInfo");
    fn_lg_del_t pLgDel = (fn_lg_del_t)(void *)GetProcAddress(h, "NetLocalGroupDel");
    CHECK(pShareAdd && pShareDel && pLgAdd && pLgSet && pLgDel, "netapi32 exports resolved");
    if (!pShareAdd || !pShareDel || !pLgAdd || !pLgSet || !pLgDel) return;

    /* Long strings (>4096 chars) accepted */
    WCHAR *long_remark = (WCHAR *)malloc(5001 * sizeof(WCHAR));
    CHECK(long_remark != NULL, "malloc long_remark");
    if (long_remark) {
        for (int i = 0; i < 5000; i++) long_remark[i] = L'x';
        long_remark[5000] = 0;
        SHARE_INFO_2_T si;
        memset(&si, 0, sizeof(si));
        si.shi2_netname = (WCHAR *)L"H68ShareTest";
        si.shi2_remark = long_remark;
        si.shi2_path = long_remark;
        DWORD pe = 0;
        CHECK(pShareAdd(NULL, 2, (BYTE *)&si, (DWORD *)g_ro_page) == ERROR_NOACCESS, "NetShareAdd(RO parm_err)");
        CHECK(pShareAdd(NULL, 2, (BYTE *)&si, &pe) == 0, "NetShareAdd(>4096 remark/path)");
        pShareDel(NULL, L"H68ShareTest", 0);

        LOCALGROUP_INFO_1_T lg = { (WCHAR *)L"H68GroupTest", long_remark };
        CHECK(pLgAdd(NULL, 1, (BYTE *)&lg, (DWORD *)g_ro_page) == ERROR_NOACCESS, "NetLocalGroupAdd(RO parm_err)");
        CHECK(pLgAdd(NULL, 1, (BYTE *)&lg, &pe) == 0, "NetLocalGroupAdd(>1024 comment)");
        CHECK(pLgSet(NULL, L"H68GroupTest", 1, (BYTE *)&lg, (DWORD *)g_na_page) == ERROR_NOACCESS, "NetLocalGroupSetInfo(NA parm_err)");

        /* Flip-page stress on SHARE_INFO_2, LOCALGROUP_INFO_1, & parm_err */
        memcpy(flip_page, &si, sizeof(si));
        memcpy((BYTE *)flip_page + 512, &lg, sizeof(lg));
        flip_resume(fa);
        for (int i = 0; i < 200; i++) {
            (void)pShareAdd(NULL, 2, (BYTE *)flip_page, (DWORD *)((BYTE *)flip_page + 256));
            (void)pShareDel(NULL, L"H68ShareTest", 0);
            (void)pLgSet(NULL, L"H68GroupTest", 1, (BYTE *)flip_page + 512, (DWORD *)((BYTE *)flip_page + 256));
        }
        flip_pause(fa);

        pLgDel(NULL, L"H68GroupTest");
        free(long_remark);
    }
}

/* ---- 11. SHCore >4096 feature IDs (H68-LIM-01) ---- */
static void test_shcore_limits(void)
{
    HMODULE h = LoadLibraryA("shcore.dll");
    CHECK(h != NULL, "LoadLibraryA(shcore.dll)");
    if (!h) return;

    typedef void (WINAPI *fn_usage_t)(uint32_t, uint32_t, uint32_t, const char *);
    typedef void (WINAPI *fn_err_t)(uint32_t, const void *);
    fn_usage_t pUsage = (fn_usage_t)(void *)GetProcAddress(h, "RecordFeatureUsage");
    fn_err_t pErr = (fn_err_t)(void *)GetProcAddress(h, "RecordFeatureError");
    CHECK(pUsage && pErr, "shcore feature exports resolved");
    if (!pUsage || !pErr) return;

    for (uint32_t i = 0; i < 4200; i++) pUsage(100000u + i, 1u, 1u, NULL);
    for (uint32_t i = 0; i < 200; i++) pErr(200000u + i, NULL);
}

/* ---- 12. ActCtx >4096 <supportedOS> manifest elements (H68-LIM-01) ---- */
static void test_actctx_limits(void)
{
    WCHAR tmp_dir[MAX_PATH], path[MAX_PATH];
    if (!GetTempPathW(MAX_PATH, tmp_dir) || !GetTempFileNameW(tmp_dir, L"h68", 0, path)) {
        CHECK(0, "GetTempFileNameW for actctx");
        return;
    }

    FILE *f = _wfopen(path, L"wb");
    CHECK(f != NULL, "open temp manifest");
    if (!f) { DeleteFileW(path); return; }
    fputs("<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n"
          "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">\n"
          "  <compatibility xmlns=\"urn:schemas-microsoft-com:compatibility.v1\">\n"
          "    <application>\n", f);
    for (int i = 0; i < 4105; i++) {
        fputs("      <supportedOS Id=\"{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}\"/>\n", f);
    }
    fputs("    </application>\n  </compatibility>\n</assembly>\n", f);
    fclose(f);

    ACTCTXW ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.cbSize = sizeof(ctx);
    ctx.lpSource = path;
    HANDLE h = CreateActCtxW(&ctx);
    CHECK(h != INVALID_HANDLE_VALUE, "CreateActCtxW(>4096 supportedOS) err=%lu", (unsigned long)GetLastError());
    if (h != INVALID_HANDLE_VALUE) {
        SIZE_T req = 0;
        QueryActCtxW(0, h, NULL, CompatibilityInformationInActivationContext, NULL, 0, &req);
        CHECK(req > 0, "QueryActCtxW size=%lu", (unsigned long)req);
        if (req > 0) {
            BYTE *buf = (BYTE *)calloc(1, req);
            SIZE_T written = 0;
            BOOL ok = buf && QueryActCtxW(0, h, NULL, CompatibilityInformationInActivationContext, buf, req, &written);
            CHECK(ok, "QueryActCtxW(CompatibilityInformationInActivationContext)");
            if (ok) {
                DWORD count = *(const DWORD *)buf;
                CHECK(count == 4105, "CompatibilityInformation ElementCount=%lu (expected 4105, cap 4096 removed)",
                      (unsigned long)count);
            }
            free(buf);
        }
        ReleaseActCtx(h);
    }
    DeleteFileW(path);
}

/* ---- 13. CredUI >1024-char username (H68-LIM-01) ---- */
static void test_credui_limits(void)
{
    HMODULE h = LoadLibraryA("credui.dll");
    CHECK(h != NULL, "LoadLibraryA(credui.dll)");
    if (!h) return;

    typedef DWORD (WINAPI *fn_parse_t)(const WCHAR *, WCHAR *, ULONG, WCHAR *, ULONG);
    fn_parse_t pParse = (fn_parse_t)(void *)GetProcAddress(h, "CredUIParseUserNameW");
    CHECK(pParse != NULL, "CredUIParseUserNameW resolved");
    if (!pParse) return;

    WCHAR in[2050], user[2050], dom[2050];
    for (int i = 0; i < 600; i++) in[i] = L'd';
    in[600] = L'\\';
    for (int i = 0; i < 1200; i++) in[601 + i] = L'u';
    in[1801] = 0;
    DWORD rc = pParse(in, user, 2050, dom, 2050);
    CHECK(rc == NO_ERROR && wcslen(dom) == 600 && wcslen(user) == 1200,
          "CredUIParseUserNameW(1801 chars) rc=%lu dom=%lu user=%lu",
          (unsigned long)rc, (unsigned long)wcslen(dom), (unsigned long)wcslen(user));
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);

    g_ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    g_na_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    void *flip_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(g_ro_page && g_na_page && flip_page, "VirtualAlloc probe pages");
    if (!g_ro_page || !g_na_page || !flip_page) return 1;

    FlipArg fa = { flip_page, 0, 1, 0 };
    HANDLE th = CreateThread(NULL, 0, flip_prot_thread, &fa, 0, NULL);
    CHECK(th != NULL, "CreateThread(flip_prot_thread)");
    while (!InterlockedCompareExchange(&fa.paused, 0, 0)) SwitchToThread();

    test_msxml(&fa, flip_page);
    test_mfplat(&fa, flip_page);
    test_comdlg(&fa, flip_page);
    test_d2d1(&fa, flip_page);
    test_powrprof(&fa, flip_page);
    test_prntvpt();
    test_propsys();
    test_com_qi_subsystems(&fa, flip_page);
    test_menu(&fa, flip_page);
    test_netapi32(&fa, flip_page);
    test_shcore_limits();
    test_actctx_limits();
    test_credui_limits();

    InterlockedExchange(&fa.stop, 1);
    if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }

    VirtualFree(flip_page, 0, MEM_RELEASE);
    VirtualFree(g_na_page, 0, MEM_RELEASE);
    VirtualFree(g_ro_page, 0, MEM_RELEASE);
    CoUninitialize();

    if (g_fails == 0) {
        printf("TEST_H68_P0_AV2_1440 OK\n");
        return 0;
    }
    fprintf(stderr, "TEST_H68_P0_AV2_1440 FAILED (%d failures)\n", g_fails);
    return 1;
}
