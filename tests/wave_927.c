/* Wave 927 dual-arch regression test:
 *  1. qedit!IAMTimeline::CreateEmptyNode: E_POINTER on NULL obj before type check; leaves *obj untouched on E_INVALIDARG.
 *  2. rpcrt4!IRpcStubBuffer::Invoke: uses IRpcChannelBuffer directly without calling QueryInterface.
 *  3. gdi32/usp10: "System" resolves as raster variable-pitch font (!(TMPF_TRUETYPE), TMPF_FIXED_PITCH) and ScriptGetGlyphABCWidth matches GetCharWidthI.
 *  4. kernel32!GetVolumePathNameW/A: Win11 26100 case preservation ("c:\\" -> "c:\\") and ERROR_MORE_DATA (234) on success, ERROR_FILENAME_EXCED_RANGE (206) when too short.
 *  5. msinfo32.exe PE stubs in System32 / SysWOW64 with valid Machine headers and SymLoadModule64/SymGetModuleInfoW64 parity.
 *  6. msxml3!XMLDocument (IPersistMoniker/IXMLError/charset/version/doctype/wrappers/Save/IEnumVARIANT) and msi!MsiInstaller automation DISPIDs/Record/RegistryValue/Products.
 */
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <ocidl.h>
#include <usp10.h>
#include <dbghelp.h>
#include <stdio.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

/* ---- 1. qedit IAMTimeline::CreateEmptyNode ---- */
static const GUID CLSID_AMTimeline_ = { 0x78530B75, 0x61F9, 0x11D2, { 0x8C, 0xAD, 0x00, 0xA0, 0x24, 0x58, 0x09, 0x02 } };
static const GUID IID_IAMTimeline_  = { 0x78530B74, 0x61F9, 0x11D2, { 0x8C, 0xAD, 0x00, 0xA0, 0x24, 0x58, 0x09, 0x02 } };

typedef struct IAMTimeline_C IAMTimeline_C;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IAMTimeline_C *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IAMTimeline_C *);
    ULONG   (WINAPI *Release)(IAMTimeline_C *);
    HRESULT (WINAPI *CreateEmptyNode)(IAMTimeline_C *, IUnknown **, DWORD);
} IAMTimeline_Vtbl;
struct IAMTimeline_C { const IAMTimeline_Vtbl *lpVtbl; };

static void test_qedit_timeline(void)
{
    IAMTimeline_C *tl = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_AMTimeline_, NULL, CLSCTX_INPROC_SERVER, &IID_IAMTimeline_, (void **)&tl);
    CHECK(hr == S_OK && tl != NULL, "CoCreateInstance(AMTimeline) hr=%#lx", (unsigned long)hr);
    if (!tl) return;

    CHECK(tl->lpVtbl->CreateEmptyNode(tl, NULL, 0) == E_POINTER, "CreateEmptyNode(NULL, 0) != E_POINTER");
    CHECK(tl->lpVtbl->CreateEmptyNode(tl, NULL, 1) == E_POINTER, "CreateEmptyNode(NULL, 1) != E_POINTER");

    IUnknown *sentinel = (IUnknown *)(uintptr_t)0x12345678;
    IUnknown *obj = sentinel;
    hr = tl->lpVtbl->CreateEmptyNode(tl, &obj, 0);
    CHECK(hr == E_INVALIDARG && obj == sentinel, "CreateEmptyNode(invalid 0) hr=%#lx obj=%p", (unsigned long)hr, (void *)obj);

    obj = sentinel;
    hr = tl->lpVtbl->CreateEmptyNode(tl, &obj, 99);
    CHECK(hr == E_INVALIDARG && obj == sentinel, "CreateEmptyNode(invalid 99) hr=%#lx obj=%p", (unsigned long)hr, (void *)obj);

    obj = NULL;
    hr = tl->lpVtbl->CreateEmptyNode(tl, &obj, 1 /* COMPOSITE */);
    CHECK(hr == S_OK && obj != NULL, "CreateEmptyNode(1) hr=%#lx", (unsigned long)hr);
    if (obj) IUnknown_Release(obj);
    tl->lpVtbl->Release(tl);
}

/* ---- 2. rpcrt4 / ole32 IRpcStubBuffer::Invoke without Channel QI ---- */
static const GUID CLSID_PSOAInterface_ = { 0x00020424, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static int g_chan_qi_called = 0;

static HRESULT WINAPI mock_tl_qi(ITypeLib *This, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_ITypeLib)) { *out = This; return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mock_tl_addref(ITypeLib *This) { (void)This; return 2; }
static ULONG WINAPI mock_tl_release(ITypeLib *This) { (void)This; return 1; }
static UINT  WINAPI mock_tl_count(ITypeLib *This) { (void)This; return 0xabcdef; }
static ITypeLibVtbl g_mock_tl_vtbl = { mock_tl_qi, mock_tl_addref, mock_tl_release, mock_tl_count };

static HRESULT WINAPI mock_chan_qi(IRpcChannelBuffer *This, REFIID iid, void **out)
{
    (void)This; (void)iid;
    g_chan_qi_called++;
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mock_chan_addref(IRpcChannelBuffer *This) { (void)This; return 2; }
static ULONG WINAPI mock_chan_release(IRpcChannelBuffer *This) { (void)This; return 1; }
static HRESULT WINAPI mock_chan_getbuf(IRpcChannelBuffer *This, RPCOLEMESSAGE *msg, REFIID iid)
{
    (void)This; (void)iid;
    msg->Buffer = calloc(1, msg->cbBuffer);
    return msg->Buffer ? S_OK : E_OUTOFMEMORY;
}
static HRESULT WINAPI mock_chan_sr(IRpcChannelBuffer *This, RPCOLEMESSAGE *m, ULONG *s) { (void)This; (void)m; (void)s; return E_NOTIMPL; }
static HRESULT WINAPI mock_chan_fb(IRpcChannelBuffer *This, RPCOLEMESSAGE *m) { (void)This; (void)m; return E_NOTIMPL; }
static HRESULT WINAPI mock_chan_ctx(IRpcChannelBuffer *This, DWORD *d, void **p) { (void)This; *d = MSHCTX_LOCAL; *p = NULL; return S_OK; }
static HRESULT WINAPI mock_chan_ic(IRpcChannelBuffer *This) { (void)This; return S_OK; }
static IRpcChannelBufferVtbl g_mock_chan_vtbl = {
    mock_chan_qi, mock_chan_addref, mock_chan_release,
    mock_chan_getbuf, mock_chan_sr, mock_chan_fb, mock_chan_ctx, mock_chan_ic
};

static void test_rpc_stub_no_chan_qi(void)
{
    CLSID psclsid;
    HRESULT hr = CoGetPSClsid(&IID_ITypeLib, &psclsid);
    CHECK(hr == S_OK, "CoGetPSClsid(ITypeLib) hr=%#lx", (unsigned long)hr);
    IPSFactoryBuffer *psf = NULL;
    hr = CoGetClassObject(&psclsid, CLSCTX_INPROC_SERVER, NULL, &IID_IPSFactoryBuffer, (void **)&psf);
    CHECK(hr == S_OK && psf != NULL, "CoGetClassObject(PSFactory) hr=%#lx", (unsigned long)hr);
    if (!psf) return;

    ITypeLibVtbl *tl_vt = &g_mock_tl_vtbl;
    IUnknown *srv = (IUnknown *)&tl_vt;
    IRpcStubBuffer *stub = NULL;
    hr = IPSFactoryBuffer_CreateStub(psf, &IID_ITypeLib, srv, &stub);
    CHECK(hr == S_OK && stub != NULL, "CreateStub(ITypeLib) hr=%#lx", (unsigned long)hr);
    if (stub) {
        IRpcChannelBufferVtbl *ch_vt = &g_mock_chan_vtbl;
        IRpcChannelBuffer *chan = (IRpcChannelBuffer *)&ch_vt;
        RPCOLEMESSAGE msg;
        memset(&msg, 0, sizeof(msg));
        msg.dataRepresentation = 0x10;
        msg.iMethod = 3;
        g_chan_qi_called = 0;
        hr = IRpcStubBuffer_Invoke(stub, &msg, chan);
        CHECK(hr == S_OK, "IRpcStubBuffer::Invoke hr=%#lx", (unsigned long)hr);
        CHECK(g_chan_qi_called == 0, "channel QI called %d times", g_chan_qi_called);
        if (msg.Buffer) {
            CHECK(*(DWORD *)msg.Buffer == 0xabcdef, "buf[0]=%#lx", (unsigned long)*(DWORD *)msg.Buffer);
            free(msg.Buffer);
        }
        IRpcStubBuffer_Release(stub);
    }
    IPSFactoryBuffer_Release(psf);
}

/* ---- 3. gdi32/usp10 System raster font ---- */
static void test_usp10_system_font(void)
{
    HDC hdc = CreateCompatibleDC(NULL);
    CHECK(hdc != NULL, "CreateCompatibleDC failed");
    if (!hdc) return;

    LOGFONTA lf;
    memset(&lf, 0, sizeof(lf));
    strcpy(lf.lfFaceName, "System");
    lf.lfHeight = 20;
    HFONT hf = CreateFontIndirectA(&lf);
    HFONT old = SelectObject(hdc, hf);

    TEXTMETRICA tm;
    CHECK(GetTextMetricsA(hdc, &tm), "GetTextMetricsA failed");
    CHECK(!(tm.tmPitchAndFamily & TMPF_TRUETYPE), "System unexpectedly TMPF_TRUETYPE (%#x)", tm.tmPitchAndFamily);
    CHECK((tm.tmPitchAndFamily & TMPF_FIXED_PITCH) != 0, "System missing TMPF_FIXED_PITCH (%#x)", tm.tmPitchAndFamily);

    WORD glyph = 0;
    CHECK(GetGlyphIndicesA(hdc, "i", 1, &glyph, 0) == 1 && glyph != 0, "GetGlyphIndicesA failed");
    SCRIPT_CACHE sc = NULL;
    ABC abc = { 99, 99, 99 };
    HRESULT hr = ScriptGetGlyphABCWidth(hdc, &sc, glyph, &abc);
    CHECK(hr == S_OK && abc.abcB != 0, "ScriptGetGlyphABCWidth hr=%#lx B=%u", (unsigned long)hr, abc.abcB);
    INT w = 0;
    CHECK(GetCharWidthI(hdc, glyph, 1, NULL, &w), "GetCharWidthI failed");
    CHECK(abc.abcA == 0 && abc.abcB == (UINT)w && abc.abcC == 0, "ABC (%d,%u,%d) != (0,%d,0)", abc.abcA, abc.abcB, abc.abcC, w);
    ScriptFreeCache(&sc);

    SelectObject(hdc, old);
    DeleteObject(hf);
    DeleteDC(hdc);
}

/* ---- 4. GetVolumePathName Pass 29 parity ---- */
static void test_volume_path_name_p29(void)
{
    WCHAR out[64];
    SetLastError(0);
    CHECK(GetVolumePathNameW(L"\\\\?\\c:\\", out, 64), "GetVolumePathNameW ext failed");
    CHECK(GetLastError() == ERROR_MORE_DATA, "ext GLE=%lu want 234", GetLastError());
    CHECK(out[4] == L'c' && wcslen(out) == 7, "ext out=%ls", out);

    SetLastError(0);
    CHECK(GetVolumePathNameW(L"c:\\", out, 64), "GetVolumePathNameW lower failed");
    CHECK(GetLastError() == ERROR_MORE_DATA, "lower GLE=%lu want 234", GetLastError());
    CHECK(out[0] == L'c' && wcslen(out) == 3, "lower out=%ls", out);

    SetLastError(0);
    CHECK(GetVolumePathNameW(L"C:\\", out, 4), "len=4 failed");
    CHECK(GetLastError() == ERROR_MORE_DATA, "len=4 GLE=%lu want 234", GetLastError());

    SetLastError(0);
    out[2] = L'X';
    CHECK(GetVolumePathNameW(L"C:\\", out, 3), "len=3 failed");
    CHECK(GetLastError() == ERROR_MORE_DATA, "len=3 GLE=%lu want 234", GetLastError());
    CHECK(wcslen(out) == 2 && out[2] == 0, "len=3 out=%ls", out);

    SetLastError(0);
    CHECK(!GetVolumePathNameW(L"C:\\", out, 2), "len=2 unexpectedly succeeded");
    CHECK(GetLastError() == ERROR_FILENAME_EXCED_RANGE, "len=2 GLE=%lu want 206", GetLastError());
}

/* ---- 5. msinfo32.exe PE stub + dbghelp SymLoadModule ---- */
static void test_msinfo32_stub(void)
{
    char sys[MAX_PATH];
    GetSystemDirectoryA(sys, MAX_PATH);
    strcat(sys, "\\msinfo32.exe");
    DWORD attr = GetFileAttributesA(sys);
    CHECK(attr != INVALID_FILE_ATTRIBUTES && !(attr & FILE_ATTRIBUTE_DIRECTORY), "missing %s", sys);

    HANDLE hf = CreateFileA(sys, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileA(%s) failed %lu", sys, GetLastError());
    if (hf != INVALID_HANDLE_VALUE) {
        BYTE hdr[0x400];
        DWORD rd = 0;
        CHECK(ReadFile(hf, hdr, sizeof(hdr), &rd, NULL) && rd >= 0x200, "ReadFile(%s) failed", sys);
        CloseHandle(hf);
        if (rd >= 0x200) {
            DWORD pe = *(const DWORD *)(hdr + 0x3C);
            CHECK(hdr[0] == 'M' && hdr[1] == 'Z' && pe + 24 <= rd && memcmp(hdr + pe, "PE\0\0", 4) == 0, "bad PE header");
            if (pe + 24 <= rd) {
                WORD mach = *(const WORD *)(hdr + pe + 4);
#ifdef _WIN64
                CHECK(mach == 0x8664, "System32 msinfo32 Machine=%#x want 0x8664", mach);
#else
                CHECK(mach == 0x014C, "SysWOW64 msinfo32 Machine=%#x want 0x014C", mach);
#endif
            }
        }
    }

    HANDLE hp = (HANDLE)(ULONG_PTR)0x44332211;
    CHECK(SymInitialize(hp, NULL, FALSE), "SymInitialize failed %lu", GetLastError());
    DWORD64 base = SymLoadModule64(hp, NULL, sys, NULL, 0, 0);
    CHECK(base != 0, "SymLoadModule64(%s) failed %lu", sys, GetLastError());
    IMAGEHLP_MODULEW64 im;
    memset(&im, 0, sizeof(im));
    im.SizeOfStruct = sizeof(im);
    CHECK(SymGetModuleInfoW64(hp, base, &im), "SymGetModuleInfoW64 failed %lu", GetLastError());
    CHECK(im.BaseOfImage == base, "wrong base");
    SymCleanup(hp);
}

/* ---- 6. msxml3:xmldoc & msi:automation ---- */
static const GUID CLSID_XMLDocument_  = { 0xCFC399AF, 0xD876, 0x11D0, { 0x9C, 0x10, 0x00, 0xC0, 0x4F, 0xC9, 0x9C, 0x8E } };
static const GUID IID_IXMLDocument_   = { 0xF52E2B61, 0x18A1, 0x11D1, { 0xB1, 0x05, 0x00, 0x80, 0x5F, 0x49, 0x91, 0x6B } };
static const GUID IID_IPersistMoniker_= { 0x79EAC9C9, 0xBAF9, 0x11CE, { 0x8C, 0x82, 0x00, 0xAA, 0x00, 0x4B, 0xA9, 0x0B } };
static const GUID IID_IXMLError_      = { 0x948C5AD3, 0xC58D, 0x11D0, { 0x9C, 0x0B, 0x00, 0xC0, 0x4F, 0xC9, 0x9C, 0x8E } };
static const GUID CLSID_MsiInstaller_ = { 0x000C1090, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };

typedef struct IXMLDoc_C IXMLDoc_C;
typedef struct IXMLElem_C IXMLElem_C;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IXMLElem_C *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IXMLElem_C *);
    ULONG   (WINAPI *Release)(IXMLElem_C *);
    HRESULT (WINAPI *GetTypeInfoCount)(IXMLElem_C *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IXMLElem_C *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(IXMLElem_C *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IXMLElem_C *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *get_tagName)(IXMLElem_C *, BSTR *);
    HRESULT (WINAPI *put_tagName)(IXMLElem_C *, BSTR);
    HRESULT (WINAPI *get_parent)(IXMLElem_C *, IXMLElem_C **);
    HRESULT (WINAPI *setAttribute)(IXMLElem_C *, BSTR, VARIANT);
    HRESULT (WINAPI *getAttribute)(IXMLElem_C *, BSTR, VARIANT *);
    HRESULT (WINAPI *removeAttribute)(IXMLElem_C *, BSTR);
    HRESULT (WINAPI *get_children)(IXMLElem_C *, IDispatch **);
    HRESULT (WINAPI *get_type)(IXMLElem_C *, LONG *);
    HRESULT (WINAPI *get_text)(IXMLElem_C *, BSTR *);
    HRESULT (WINAPI *put_text)(IXMLElem_C *, BSTR);
    HRESULT (WINAPI *addChild)(IXMLElem_C *, IXMLElem_C *, LONG, LONG);
    HRESULT (WINAPI *removeChild)(IXMLElem_C *, IXMLElem_C *);
} IXMLElem_Vtbl;
struct IXMLElem_C { const IXMLElem_Vtbl *lpVtbl; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(IXMLDoc_C *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IXMLDoc_C *);
    ULONG   (WINAPI *Release)(IXMLDoc_C *);
    HRESULT (WINAPI *GetTypeInfoCount)(IXMLDoc_C *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IXMLDoc_C *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(IXMLDoc_C *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IXMLDoc_C *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *get_root)(IXMLDoc_C *, IXMLElem_C **);
    HRESULT (WINAPI *get_fileSize)(IXMLDoc_C *, BSTR *);
    HRESULT (WINAPI *get_fileModifiedDate)(IXMLDoc_C *, BSTR *);
    HRESULT (WINAPI *get_fileUpdatedDate)(IXMLDoc_C *, BSTR *);
    HRESULT (WINAPI *get_URL)(IXMLDoc_C *, BSTR *);
    HRESULT (WINAPI *put_URL)(IXMLDoc_C *, BSTR);
    HRESULT (WINAPI *get_mimeType)(IXMLDoc_C *, BSTR *);
    HRESULT (WINAPI *get_readyState)(IXMLDoc_C *, LONG *);
    HRESULT (WINAPI *get_charset)(IXMLDoc_C *, BSTR *);
    HRESULT (WINAPI *put_charset)(IXMLDoc_C *, BSTR);
    HRESULT (WINAPI *get_version)(IXMLDoc_C *, BSTR *);
    HRESULT (WINAPI *get_doctype)(IXMLDoc_C *, BSTR *);
    HRESULT (WINAPI *get_dtdURL)(IXMLDoc_C *, BSTR *);
    HRESULT (WINAPI *createElement)(IXMLDoc_C *, VARIANT, VARIANT, IXMLElem_C **);
} IXMLDoc_Vtbl;
struct IXMLDoc_C { const IXMLDoc_Vtbl *lpVtbl; };

static HRESULT load_xml_str(IPersistStreamInit *psi, const char *xml)
{
    IStream *stm = NULL;
    HRESULT hr = CreateStreamOnHGlobal(NULL, TRUE, &stm);
    if (hr != S_OK) return hr;
    ULONG w = 0;
    IStream_Write(stm, xml, (ULONG)strlen(xml), &w);
    LARGE_INTEGER z = { { 0, 0 } };
    IStream_Seek(stm, z, STREAM_SEEK_SET, NULL);
    hr = IPersistStreamInit_Load(psi, stm);
    IStream_Release(stm);
    return hr;
}

static void test_xmldoc_and_msi(void)
{
    IXMLDoc_C *doc = NULL;
    CHECK(CoCreateInstance(&CLSID_XMLDocument_, NULL, CLSCTX_INPROC_SERVER, &IID_IXMLDocument_, (void **)&doc) == S_OK, "CoCreateInstance(XMLDocument)");
    if (doc) {
        IUnknown *pm = NULL, *xe = NULL;
        CHECK(doc->lpVtbl->QueryInterface(doc, &IID_IPersistMoniker_, (void **)&pm) == S_OK && pm, "QI IPersistMoniker");
        if (pm) IUnknown_Release(pm);
        CHECK(doc->lpVtbl->QueryInterface(doc, &IID_IXMLError_, (void **)&xe) == S_OK && xe, "QI IXMLError");
        if (xe) IUnknown_Release(xe);

        CHECK(doc->lpVtbl->get_charset(doc, NULL) == E_INVALIDARG, "get_charset(NULL)");
        CHECK(doc->lpVtbl->get_version(doc, NULL) == E_INVALIDARG, "get_version(NULL)");
        CHECK(doc->lpVtbl->get_doctype(doc, NULL) == E_INVALIDARG, "get_doctype(NULL)");
        CHECK(doc->lpVtbl->get_root(doc, NULL) == E_INVALIDARG, "get_root(NULL)");

        IPersistStreamInit *psi = NULL;
        CHECK(doc->lpVtbl->QueryInterface(doc, &IID_IPersistStreamInit, (void **)&psi) == S_OK && psi, "QI PSI");
        if (psi) {
            CHECK(IPersistStreamInit_GetSizeMax(psi, NULL) == E_NOTIMPL, "GetSizeMax(NULL)");
            CHECK(IPersistStreamInit_Save(psi, NULL, FALSE) == E_INVALIDARG, "Save(NULL)");

            CHECK(load_xml_str(psi, "<?xml version=\"1.0\" encoding=\"uTf-8\"?><a/>") == S_OK, "load uTf-8");
            BSTR s = NULL;
            CHECK(doc->lpVtbl->get_charset(doc, &s) == S_OK && s && !wcscmp(s, L"uTf-8"), "charset uTf-8");
            SysFreeString(s);
            CHECK(doc->lpVtbl->get_doctype(doc, &s) == S_FALSE && s == NULL, "empty doctype S_FALSE");

            CHECK(load_xml_str(psi, "<?xml version=\"1.0\" encoding=\"bad\"?><a/>") == (HRESULT)0xC00CE56E, "bad encoding");
            CHECK(load_xml_str(psi, "<?xml version=\"1.1\"?><a/>") == (HRESULT)0xC00CE57F, "bad version");

            CHECK(load_xml_str(psi, "<?xml version=\"1.0\"?><!DOCTYPE greeting [<!ELEMENT greeting (#PCDATA)>]><a/>") == S_OK, "load doctype");
            CHECK(doc->lpVtbl->get_doctype(doc, &s) == S_OK && s && !wcscmp(s, L"GREETING"), "uppercase doctype");
            SysFreeString(s);

            IXMLElem_C *r1 = NULL, *r2 = NULL;
            CHECK(doc->lpVtbl->get_root(doc, &r1) == S_OK && doc->lpVtbl->get_root(doc, &r2) == S_OK && r1 != r2, "distinct root wrappers");
            BSTR d = SysAllocString(L"d");
            CHECK(r1->lpVtbl->put_tagName(r1, d) == S_OK, "put_tagName");
            CHECK(r1->lpVtbl->put_text(r1, d) == E_NOTIMPL, "put_text on ELEMENT == E_NOTIMPL");
            SysFreeString(d);
            CHECK(r2->lpVtbl->get_tagName(r2, &s) == S_OK && s && !wcscmp(s, L"D"), "shared node tag D");
            SysFreeString(s);
            r1->lpVtbl->Release(r1);
            r2->lpVtbl->Release(r2);

            IStream *out = NULL;
            CHECK(CreateStreamOnHGlobal(NULL, TRUE, &out) == S_OK, "CreateStreamOnHGlobal");
            CHECK(IPersistStreamInit_Save(psi, out, FALSE) == S_OK, "PSI::Save");
            STATSTG st = { 0 };
            CHECK(IStream_Stat(out, &st, 0) == S_OK && st.cbSize.QuadPart > 0, "saved size > 0");
            IStream_Release(out);
            IPersistStreamInit_Release(psi);
        }
        doc->lpVtbl->Release(doc);
    }

    /* MSI Installer automation */
    IDispatch *inst = NULL;
    CHECK(CoCreateInstance(&CLSID_MsiInstaller_, NULL, CLSCTX_INPROC_SERVER, &IID_IDispatch, (void **)&inst) == S_OK, "CoCreateInstance(MsiInstaller)");
    if (inst) {
        static const struct { const WCHAR *name; DISPID want; } dids[] = {
            { L"CreateRecord", 1 }, { L"OpenPackage", 2 }, { L"OpenDatabase", 4 },
            { L"SummaryInformation", 5 }, { L"UILevel", 6 }, { L"InstallProduct", 8 },
            { L"Version", 9 }, { L"RegistryValue", 11 }, { L"ProductState", 17 },
            { L"ProductInfo", 18 }, { L"Products", 35 }, { L"RelatedProducts", 40 },
        };
        for (size_t i = 0; i < sizeof(dids) / sizeof(dids[0]); i++) {
            LPOLESTR nm = (LPOLESTR)dids[i].name;
            DISPID got = -99;
            CHECK(IDispatch_GetIDsOfNames(inst, &IID_NULL, &nm, 1, 0, &got) == S_OK && got == dids[i].want,
                  "DISPID(%ls)=%ld want %ld", dids[i].name, got, dids[i].want);
        }
        CHECK(IDispatch_Invoke(inst, DISPID_UNKNOWN, &IID_NULL, 0, DISPATCH_METHOD, NULL, NULL, NULL, NULL) == DISP_E_MEMBERNOTFOUND,
              "Invoke(DISPID_UNKNOWN, NULL)");

        /* CreateRecord(2) */
        VARIANT arg, res;
        VariantInit(&arg); arg.vt = VT_I4; arg.lVal = 2;
        VariantInit(&res);
        DISPPARAMS dp = { &arg, NULL, 1, 0 };
        EXCEPINFO ex; memset(&ex, 0, sizeof(ex));
        CHECK(IDispatch_Invoke(inst, 1, &IID_NULL, 0, DISPATCH_METHOD, &dp, &res, &ex, NULL) == S_OK && res.vt == VT_DISPATCH && res.pdispVal,
              "CreateRecord(2)");
        if (res.vt == VT_DISPATCH && res.pdispVal) {
            IDispatch *rec = res.pdispVal;
            LPOLESTR fnm = (LPOLESTR)L"FieldCount";
            DISPID fdid = -1;
            CHECK(IDispatch_GetIDsOfNames(rec, &IID_NULL, &fnm, 1, 0, &fdid) == S_OK, "Record.FieldCount");
            DISPPARAMS dp0 = { NULL, NULL, 0, 0 };
            VARIANT fc; VariantInit(&fc);
            CHECK(IDispatch_Invoke(rec, fdid, &IID_NULL, 0, DISPATCH_PROPERTYGET, &dp0, &fc, NULL, NULL) == S_OK && fc.vt == VT_I4 && fc.lVal == 2,
                  "Record.FieldCount == 2");
            VariantClear(&fc);
        }
        VariantClear(&res);

        /* Products -> StringList */
        DISPPARAMS dp0 = { NULL, NULL, 0, 0 };
        VariantInit(&res);
        CHECK(IDispatch_Invoke(inst, 35, &IID_NULL, 0, DISPATCH_PROPERTYGET, &dp0, &res, NULL, NULL) == S_OK && res.vt == VT_DISPATCH && res.pdispVal,
              "Installer.Products");
        VariantClear(&res);

        IDispatch_Release(inst);
    }
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    test_qedit_timeline();
    test_rpc_stub_no_chan_qi();
    test_usp10_system_font();
    test_volume_path_name_p29();
    test_msinfo32_stub();
    test_xmldoc_and_msi();
    CoUninitialize();

    if (g_fail) {
        fprintf(stderr, "WAVE_927 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("WAVE_927 OK\n");
    return 0;
}
