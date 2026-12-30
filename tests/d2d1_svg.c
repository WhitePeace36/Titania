/* d2d1_svg: Direct2D SVG documents (ID2D1DeviceContext5::CreateSvgDocument/DrawSvgDocument, ID2D1SvgDocument,
 * ID2D1SvgElement, ID2D1SvgPaint/StrokeDashArray/PointCollection/PathData). Every method is called by its Windows SDK
 * vtable slot (MSVC order: overloads reversed), so the layout is tested too. Parsing (hostile input included), the DOM,
 * attributes, Serialize/Deserialize round trips and the pixels DrawSvgDocument makes. "nogpu": nothing (no context). */
#define COBJMACROS
#define CINTERFACE
#include <math.h>
#include <stdio.h>
#include <string.h>
#include <windows.h>
#include <initguid.h>
#include <d3d11.h>
#include <dxgi.h>
#include <d2d1.h>
#include <d2d1_1.h>
typedef struct ID2D1Image ID2D1Image;   /* the C headers only name the struct */

static int failures, checks;
#define ok(c, ...) do { checks++; if (!(c)) { failures++; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); } } while (0)
#define REL(o) IUnknown_Release((IUnknown *)(o))
#define RT(c) ((ID2D1RenderTarget *)(c))
#define GARBAGE ((void *)(ULONG_PTR)0xdeadbeef)
#define SLOT(o, i) ((*(void ***)(o))[i])
#define INSUFFICIENT ((HRESULT)0x8007007A)
#define WRONG_FACTORY ((HRESULT)0x88990012)

static const GUID IID_Factory7 = { 0xbdc2bdd3, 0xb96c, 0x4de6, { 0xbd, 0xf7, 0x99, 0xd4, 0x74, 0x54, 0x54, 0xde } };
static const GUID IID_SvgAttribute = { 0xc9cdb0dd, 0xf8c9, 0x4e70, { 0xb7, 0xc2, 0x30, 0x1c, 0x80, 0x29, 0x2c, 0x5e } };
static const GUID IID_SvgPaint = { 0xd59bab0a, 0x68a2, 0x455b, { 0xa5, 0xdc, 0x9e, 0xb2, 0x85, 0x4e, 0x24, 0x90 } };
static const GUID IID_SvgDashes = { 0xf1c0ca52, 0x92a3, 0x4f00, { 0xb4, 0xce, 0xf3, 0x56, 0x91, 0xef, 0xd9, 0xd9 } };
static const GUID IID_SvgPoints = { 0x9dbe4c0d, 0x3572, 0x4dd9, { 0x98, 0x25, 0x55, 0x30, 0x81, 0x3b, 0xb7, 0x12 } };
static const GUID IID_SvgPathData = { 0xc095e4f4, 0xbb98, 0x43d6, { 0x97, 0x45, 0x4d, 0x1b, 0x84, 0xec, 0x98, 0x88 } };
static const GUID IID_SvgElement = { 0xac7b67a6, 0x183e, 0x49c1, { 0xa8, 0x23, 0x0e, 0xbe, 0x40, 0xb0, 0xdb, 0x29 } };
static const GUID IID_SvgDocument = { 0x86b88e4d, 0xafa4, 0x4d7b, { 0x88, 0xe4, 0x68, 0xa5, 0x1c, 0x4a, 0x0a, 0xec } };

/* d2d1svg.h slots (ID2D1Resource: 0..3) */
enum { DOC_SET_VIEWPORT = 4, DOC_GET_VIEWPORT, DOC_SET_ROOT, DOC_GET_ROOT, DOC_FIND, DOC_SERIALIZE, DOC_DESERIALIZE, DOC_PAINT,
       DOC_DASHES, DOC_POINTS, DOC_PATH };
enum { EL_DOC = 4, EL_TAG, EL_TAG_LEN, EL_IS_TEXT, EL_PARENT, EL_HAS_KIDS, EL_FIRST, EL_LAST, EL_PREV, EL_NEXT, EL_INSERT, EL_APPEND,
       EL_REPLACE, EL_REMOVE, EL_CREATE, EL_SPECIFIED, EL_SPEC_COUNT, EL_SPEC_NAME, EL_SPEC_NAME_LEN, EL_REMOVE_ATTR, EL_SET_TEXT,
       EL_GET_TEXT, EL_TEXT_LEN, EL_SET_OBJ, EL_SET_POD, EL_SET_STR, EL_GET_OBJ, EL_GET_POD, EL_GET_STR, EL_VALUE_LEN };
enum { AT_ELEMENT = 4, AT_CLONE };
enum { PA_SET_TYPE = 6, PA_GET_TYPE, PA_SET_COLOR, PA_GET_COLOR, PA_SET_ID, PA_GET_ID, PA_ID_LEN };
enum { DA_REMOVE = 6, DA_UPDATE_LEN, DA_UPDATE_F, DA_GET_LEN, DA_GET_F, DA_COUNT };
enum { PT_REMOVE = 6, PT_UPDATE, PT_GET, PT_COUNT };
enum { PD_REMOVE_DATA = 6, PD_UPDATE_DATA, PD_GET_DATA, PD_DATA_COUNT, PD_REMOVE_CMDS, PD_UPDATE_CMDS, PD_GET_CMDS, PD_CMD_COUNT, PD_GEOMETRY };
#define DC6_BASE ((int)(sizeof(ID2D1DeviceContextVtbl) / sizeof(void *)))
enum { DC5_CREATE_SVG = 23, DC5_DRAW_SVG = 24 };
enum { POD_FLOAT = 0, POD_COLOR = 1, POD_DISPLAY = 3, POD_MATRIX = 8, POD_VIEWBOX = 12, POD_LENGTH = 13 };
typedef struct { FLOAT value; UINT32 units; } SVG_LENGTH;
typedef struct { FLOAT x, y, width, height; } SVG_VIEWBOX;

typedef HRESULT (WINAPI *create_doc_t)(void *, IStream *, D2D1_SIZE_F, void **);
typedef void (WINAPI *draw_doc_t)(void *, void *);
typedef HRESULT (WINAPI *hr_size_t)(void *, D2D1_SIZE_F);
typedef D2D1_SIZE_F *(WINAPI *get_size_t)(void *, D2D1_SIZE_F *);
typedef HRESULT (WINAPI *hr_p_t)(void *, void *);
typedef HRESULT (WINAPI *hr_pp_t)(void *, void *, void *);
typedef void (WINAPI *void_pp_t)(void *, void **);
typedef HRESULT (WINAPI *find_t)(void *, const WCHAR *, void **);
typedef HRESULT (WINAPI *paint_t)(void *, UINT32, const D2D1_COLOR_F *, const WCHAR *, void **);
typedef HRESULT (WINAPI *arr_t)(void *, const void *, UINT32, void **);
typedef HRESULT (WINAPI *path_t)(void *, const FLOAT *, UINT32, const UINT32 *, UINT32, void **);
typedef HRESULT (WINAPI *str_n_t)(void *, WCHAR *, UINT32);
typedef UINT32 (WINAPI *u32_t)(void *);
typedef BOOL (WINAPI *specified_t)(void *, const WCHAR *, BOOL *);
typedef HRESULT (WINAPI *spec_name_t)(void *, UINT32, WCHAR *, UINT32, BOOL *);
typedef HRESULT (WINAPI *name_t)(void *, const WCHAR *);
typedef HRESULT (WINAPI *set_text_t)(void *, const WCHAR *, UINT32);
typedef HRESULT (WINAPI *set_obj_t)(void *, const WCHAR *, void *);
typedef HRESULT (WINAPI *set_pod_t)(void *, const WCHAR *, UINT32, const void *, UINT32);
typedef HRESULT (WINAPI *set_str_t)(void *, const WCHAR *, UINT32, const WCHAR *);
typedef HRESULT (WINAPI *get_obj_t)(void *, const WCHAR *, const GUID *, void **);
typedef HRESULT (WINAPI *get_pod_t)(void *, const WCHAR *, UINT32, void *, UINT32);
typedef HRESULT (WINAPI *get_str_t)(void *, const WCHAR *, UINT32, WCHAR *, UINT32);
typedef HRESULT (WINAPI *value_len_t)(void *, const WCHAR *, UINT32, UINT32 *);
typedef HRESULT (WINAPI *hr_u32_t)(void *, UINT32);
typedef HRESULT (WINAPI *upd_t)(void *, const void *, UINT32, UINT32);
typedef HRESULT (WINAPI *get_arr_t)(void *, void *, UINT32, UINT32);
typedef HRESULT (WINAPI *geom_t)(void *, UINT32, void **);
typedef void (WINAPI *get_color_t)(void *, D2D1_COLOR_F *);
typedef HRESULT (WINAPI *set_color_t)(void *, const D2D1_COLOR_F *);

static ID3D11Device *dev;
static ID3D11DeviceContext *ctx;
static IDXGIDevice *dxgi;
static void *factory, *device;
static ID2D1DeviceContext *dc;
static ID2D1Bitmap1 *target;
#define W 32
static ID3D11Texture2D *tex, *staging;
static DWORD pix[W * W];

/* ---- helpers ---- */
static IStream *stream_of(const char *s)
{
    IStream *st = NULL;
    CreateStreamOnHGlobal(NULL, TRUE, &st);
    if (st && s) {
        LARGE_INTEGER zero = { 0 };
        IStream_Write(st, s, (ULONG)strlen(s), NULL);
        IStream_Seek(st, zero, STREAM_SEEK_SET, NULL);
    }
    return st;
}
static void *make_doc(const char *xml, float w, float h, HRESULT *phr)
{
    IStream *st = xml ? stream_of(xml) : NULL;
    void *doc = GARBAGE;
    D2D1_SIZE_F vp = { w, h };
    HRESULT hr = ((create_doc_t)SLOT(dc, DC6_BASE + DC5_CREATE_SVG))(dc, st, vp, &doc);
    if (st) IStream_Release(st);
    if (phr) *phr = hr;
    else ok(hr == S_OK && doc && doc != GARBAGE, "CreateSvgDocument: %#lx", hr);
    return SUCCEEDED(hr) ? doc : NULL;
}
static void *root_of(void *doc) { void *r = NULL; ((void_pp_t)SLOT(doc, DOC_GET_ROOT))(doc, &r); return r; }
static void *find(void *doc, const WCHAR *id) { void *e = GARBAGE; HRESULT hr = ((find_t)SLOT(doc, DOC_FIND))(doc, id, &e); ok(hr == S_OK, "FindElementById: %#lx", hr); return e; }
static int tag_is(void *el, const WCHAR *want)
{
    WCHAR b[64];
    return el && ((str_n_t)SLOT(el, EL_TAG))(el, b, 64) == S_OK && !wcscmp(b, want);
}
static int str_attr(void *el, const WCHAR *name, WCHAR *out, UINT32 n) { return ((get_str_t)SLOT(el, EL_GET_STR))(el, name, 0, out, n) == S_OK; }
static HRESULT set_str(void *el, const WCHAR *name, const WCHAR *v) { return ((set_str_t)SLOT(el, EL_SET_STR))(el, name, 0, v); }
static void *child(void *el, const WCHAR *tag) { void *c = NULL; HRESULT hr = ((find_t)SLOT(el, EL_CREATE))(el, tag, &c); ok(hr == S_OK && c, "CreateChild: %#lx", hr); return c; }
/* the serialised text of a document (or subtree) */
static char *serialize(void *doc, void *sub)
{
    static char buf[8192];
    IStream *st = stream_of(NULL);
    HRESULT hr = ((hr_pp_t)SLOT(doc, DOC_SERIALIZE))(doc, st, sub);
    ok(hr == S_OK, "Serialize: %#lx", hr);
    LARGE_INTEGER zero = { 0 };
    ULONG got = 0;
    IStream_Seek(st, zero, STREAM_SEEK_SET, NULL);
    IStream_Read(st, buf, sizeof buf - 1, &got);
    buf[got] = 0;
    IStream_Release(st);
    return buf;
}

/* ---- documents and parsing ---- */
static void test_create(void)
{
    HRESULT hr;
    void *doc = make_doc(NULL, 10, 20, NULL), *o = GARBAGE;
    if (!doc) return;
    void *root = root_of(doc);
    ok(tag_is(root, L"svg"), "an empty document has an <svg> root");
    D2D1_SIZE_F s = { 0, 0 }, *ps = ((get_size_t)SLOT(doc, DOC_GET_VIEWPORT))(doc, &s);
    ok(ps == &s && s.width == 10 && s.height == 20, "GetViewportSize: %p %g %g", (void *)ps, s.width, s.height);
    D2D1_SIZE_F bad = { -1, 5 };
    ok(((hr_size_t)SLOT(doc, DOC_SET_VIEWPORT))(doc, bad) == E_INVALIDARG, "SetViewportSize(-1)");
    ok(((hr_p_t)SLOT(doc, DOC_SET_ROOT))(doc, NULL) == E_INVALIDARG, "SetRoot(NULL)");
    void *g = child(root, L"g");
    ok(((hr_p_t)SLOT(doc, DOC_SET_ROOT))(doc, g) == E_INVALIDARG, "SetRoot(<g>)");
    void *f = NULL;
    ID2D1Resource_GetFactory((ID2D1Resource *)doc, (ID2D1Factory **)&f);
    ok(f == factory, "GetFactory: %p", f);
    if (f) REL(f);
    ok(IUnknown_QueryInterface((IUnknown *)doc, &IID_SvgDocument, &o) == S_OK && o == doc, "QI(ID2D1SvgDocument)");
    if (o == doc) REL(o);
    REL(g); REL(root); REL(doc);

    /* misuse */
    D2D1_SIZE_F vp = { 1, 1 }, nan = { NAN, 1 };
    ok(((create_doc_t)SLOT(dc, DC6_BASE + DC5_CREATE_SVG))(dc, NULL, vp, NULL) == E_POINTER, "CreateSvgDocument(NULL out)");
    o = GARBAGE;
    hr = ((create_doc_t)SLOT(dc, DC6_BASE + DC5_CREATE_SVG))(dc, NULL, nan, &o);
    ok(hr == E_INVALIDARG && !o, "CreateSvgDocument(NaN): %#lx %p", hr, o);
    static const char *const bad_xml[] = { "", "<svg", "not xml at all", "<g/>", "<svg><g></svg>", "<foo xmlns='urn:x'/>" };
    for (int i = 0; i < (int)(sizeof bad_xml / sizeof *bad_xml); i++) {
        void *d = make_doc(bad_xml[i], 1, 1, &hr);
        ok(FAILED(hr) && !d, "bad XML %d: %#lx", i, hr);
        if (d) REL(d);
    }
    /* external entities are never fetched, DTDs never loaded; the document still parses */
    void *d = make_doc("<?xml version='1.0'?><!DOCTYPE svg [<!ENTITY x SYSTEM 'file:///etc/passwd'>]>"
                       "<svg xmlns='http://www.w3.org/2000/svg'><title>&x;</title><desc>ok</desc></svg>", 1, 1, &hr);
    ok(hr == S_OK && d, "external entity document: %#lx", hr);
    if (d) {
        void *r = root_of(d), *t = NULL, *ds = NULL;
        ((void_pp_t)SLOT(r, EL_FIRST))(r, &t);
        ok(t && ((u32_t)SLOT(t, EL_IS_TEXT))(t) && ((u32_t)SLOT(t, EL_TEXT_LEN))(t) == 0, "the entity stays unexpanded");
        ((void_pp_t)SLOT(r, EL_LAST))(r, &ds);
        WCHAR b[8];
        ok(ds && ((str_n_t)SLOT(ds, EL_GET_TEXT))(ds, b, 8) == S_OK && !wcscmp(b, L"ok"), "desc text");
        ok(ds && ((str_n_t)SLOT(ds, EL_GET_TEXT))(ds, b, 2) == INSUFFICIENT, "short buffer");
        if (t) REL(t);
        if (ds) REL(ds);
        REL(r); REL(d);
    }
    /* deep nesting: iterative build/serialize/release handles 1000 nested groups with no artificial depth cap or stack overflow */
    static char deep[20000];
    strcpy(deep, "<svg>");
    for (int i = 0; i < 1000; i++) strcat(deep, "<g>");
    for (int i = 0; i < 1000; i++) strcat(deep, "</g>");
    strcat(deep, "</svg>");
    d = make_doc(deep, 1, 1, &hr);
    ok(hr == S_OK && d, "1000 nested groups: %#lx", hr);
    if (d) {
        char *ser = serialize(d, NULL);
        ok(ser && strlen(ser) > 7000, "1000 nested groups serialize");
        free(ser);
        REL(d);
    }
    /* unknown elements and attributes and editor namespaces are left out */
    d = make_doc("<svg xmlns='http://www.w3.org/2000/svg' xmlns:ink='urn:ink' bogus='1' width='5'><ink:meta/><frob/><rect id='a'/></svg>", 1, 1, NULL);
    if (d) {
        void *r = root_of(d), *k = NULL;
        ok(((u32_t)SLOT(r, EL_SPEC_COUNT))(r) == 1, "only width is kept: %u", ((u32_t)SLOT(r, EL_SPEC_COUNT))(r));
        ((void_pp_t)SLOT(r, EL_FIRST))(r, &k);
        ok(tag_is(k, L"rect"), "only <rect> is kept");
        if (k) REL(k);
        REL(r); REL(d);
    }
}

/* ---- the tree ---- */
static void test_dom(void)
{
    void *doc = make_doc("<svg xmlns='http://www.w3.org/2000/svg'><g id='g1'><rect id='r1'/><circle id='c1'/></g></svg>", 32, 32, NULL);
    if (!doc) return;
    void *root = root_of(doc), *g = find(doc, L"g1"), *r = find(doc, L"r1"), *c = find(doc, L"c1"), *o;
    ok(tag_is(g, L"g") && tag_is(r, L"rect") && tag_is(c, L"circle"), "FindElementById");
    o = NULL;
    ok(IUnknown_QueryInterface((IUnknown *)r, &IID_SvgElement, &o) == S_OK && o == r, "QI(ID2D1SvgElement)");
    if (o) REL(o);
    o = GARBAGE;
    ok(((find_t)SLOT(doc, DOC_FIND))(doc, L"none", &o) == S_OK && !o, "FindElementById(missing): %p", o);
    ok(((find_t)SLOT(doc, DOC_FIND))(doc, NULL, &o) == E_INVALIDARG, "FindElementById(NULL)");
    WCHAR b[8];
    ok(((u32_t)SLOT(c, EL_TAG_LEN))(c) == 6 && ((str_n_t)SLOT(c, EL_TAG))(c, b, 6) == INSUFFICIENT, "tag length and short buffer");
    o = NULL;
    ((void_pp_t)SLOT(r, EL_PARENT))(r, &o);
    ok(o == g, "GetParent");
    if (o) REL(o);
    ok(((hr_pp_t)SLOT(g, EL_NEXT))(g, r, &o) == S_OK && o == c, "GetNextChild");
    if (o) REL(o);
    ok(((hr_pp_t)SLOT(g, EL_PREV))(g, r, &o) == S_OK && !o, "GetPreviousChild of the first");
    ok(((hr_pp_t)SLOT(g, EL_NEXT))(g, root, &o) == E_INVALIDARG, "GetNextChild(not a child)");
    void *doc2 = NULL;
    ((void_pp_t)SLOT(r, EL_DOC))(r, &doc2);
    ok(doc2 == doc, "GetDocument");
    if (doc2) REL(doc2);

    /* insert, move, replace, remove */
    void *e = child(root, L"ellipse");
    ok(((u32_t)SLOT(root, EL_HAS_KIDS))(root), "HasChildren");
    ok(((hr_pp_t)SLOT(g, EL_INSERT))(g, e, r) == S_OK, "InsertChildBefore (moves it)");
    ((void_pp_t)SLOT(g, EL_FIRST))(g, &o);
    ok(o == e, "inserted first");
    if (o) REL(o);
    ((void_pp_t)SLOT(root, EL_LAST))(root, &o);
    ok(o == g, "moved out of the root");
    if (o) REL(o);
    ok(((hr_p_t)SLOT(r, EL_APPEND))(r, g) == E_INVALIDARG, "AppendChild(an ancestor)");
    ok(((hr_p_t)SLOT(r, EL_APPEND))(r, r) == E_INVALIDARG, "AppendChild(itself)");
    ok(((hr_p_t)SLOT(g, EL_APPEND))(g, root) == E_INVALIDARG, "AppendChild(the root)");
    ok(((hr_p_t)SLOT(g, EL_APPEND))(g, NULL) == E_INVALIDARG, "AppendChild(NULL)");
    ok(((hr_pp_t)SLOT(g, EL_REPLACE))(g, c, e) == S_OK, "ReplaceChild");
    ((void_pp_t)SLOT(e, EL_PARENT))(e, &o);
    ok(!o, "the replaced child has no parent");
    ok(((hr_p_t)SLOT(g, EL_REMOVE))(g, e) == E_INVALIDARG, "RemoveChild(not a child)");
    ok(((hr_p_t)SLOT(g, EL_REMOVE))(g, r) == S_OK, "RemoveChild");
    o = GARBAGE;
    ok(((find_t)SLOT(r, EL_CREATE))(r, L"blink", &o) == E_INVALIDARG && !o, "CreateChild(unknown tag)");
    ok(((find_t)SLOT(r, EL_CREATE))(r, NULL, &o) == E_INVALIDARG, "CreateChild(NULL)");
    /* an element another document made */
    void *other = make_doc(NULL, 1, 1, NULL), *oroot = other ? root_of(other) : NULL;
    if (oroot) {
        ok(((hr_p_t)SLOT(g, EL_APPEND))(g, oroot) == E_INVALIDARG, "AppendChild(another document's element)");
        REL(oroot);
        REL(other);
    }
    /* an element outlives its document */
    REL(g); REL(c); REL(e); REL(root);
    ok(REL(doc) == 0, "nothing keeps the document");
    o = GARBAGE;
    ((void_pp_t)SLOT(r, EL_DOC))(r, &o);
    ok(!o, "GetDocument after the document is gone: %p", o);
    ok(tag_is(r, L"rect"), "the element still works");
    REL(r);

    /* a parent dies while its child is held: the child's weak parent pointer is cleared, not left dangling */
    doc = make_doc("<svg xmlns='http://www.w3.org/2000/svg'><g><rect id='k'/></g></svg>", 1, 1, NULL);
    if (!doc) return;
    void *k = find(doc, L"k");
    ok(REL(doc) == 0, "the document and its tree go");
    o = GARBAGE;
    ((void_pp_t)SLOT(k, EL_PARENT))(k, &o);
    ok(!o, "GetParent after the parent is gone: %p", o);
    REL(k);

    /* a child freed by its dying parent can be adopted, and the dead parent's teardown never clears the new parent */
    doc = make_doc("<svg xmlns='http://www.w3.org/2000/svg'><g id='p'><rect id='k'/></g></svg>", 1, 1, NULL);
    if (!doc) return;
    root = root_of(doc);
    g = find(doc, L"p");
    k = find(doc, L"k");
    ok(((hr_p_t)SLOT(root, EL_REMOVE))(root, g) == S_OK, "RemoveChild(parent)");
    ok(REL(g) == 0, "the parent goes while its child is held");
    ok(((hr_p_t)SLOT(root, EL_APPEND))(root, k) == S_OK, "AppendChild(the orphan)");
    o = GARBAGE;
    ((void_pp_t)SLOT(k, EL_PARENT))(k, &o);
    ok(o == root, "GetParent is the new parent: %p", o);
    if (o && o != GARBAGE) REL(o);
    REL(k); REL(root);
    ok(REL(doc) == 0, "nothing keeps the document");
}

/* ---- attributes ---- */
static void test_attributes(void)
{
    void *doc = make_doc(NULL, 32, 32, NULL);
    if (!doc) return;
    void *root = root_of(doc), *r = child(root, L"rect"), *o;
    float f = 7;
    WCHAR b[64];
    BOOL inh = 2;
    ok(((set_pod_t)SLOT(r, EL_SET_POD))(r, L"width", POD_FLOAT, &f, 4) == S_OK && str_attr(r, L"width", b, 64) && !wcscmp(b, L"7"), "FLOAT -> string");
    ok(set_str(r, L"height", L" 50% ") == S_OK, "a percentage");
    SVG_LENGTH len = { 0, 9 };
    ok(((get_pod_t)SLOT(r, EL_GET_POD))(r, L"height", POD_LENGTH, &len, 8) == S_OK && len.value == 50 && len.units == 1, "LENGTH: %g %u", len.value, len.units);
    ok(((get_pod_t)SLOT(r, EL_GET_POD))(r, L"height", POD_FLOAT, &f, 4) == E_INVALIDARG, "FLOAT of a percentage");
    ok(((get_pod_t)SLOT(r, EL_GET_POD))(r, L"width", POD_FLOAT, &f, 8) == E_INVALIDARG, "wrong size");
    ok(((get_pod_t)SLOT(r, EL_GET_POD))(r, L"fill", POD_FLOAT, &f, 4) == E_INVALIDARG, "wrong type");
    ok(((get_pod_t)SLOT(r, EL_GET_POD))(r, L"x", POD_FLOAT, &f, 4) == E_INVALIDARG, "not specified");
    ok(set_str(r, L"width", L"abc") == E_INVALIDARG && str_attr(r, L"width", b, 64) && !wcscmp(b, L"7"), "a bad value changes nothing");
    ok(set_str(r, L"frobnicate", L"1") == E_INVALIDARG, "unknown attribute");
    ok(((set_str_t)SLOT(r, EL_SET_STR))(r, L"width", 1, L"5") == E_INVALIDARG, "ID string type for a number");
    ok(((set_str_t)SLOT(r, EL_SET_STR))(r, L"id", 1, L"me") == S_OK, "ID string type for id");
    ok(set_str(r, L"transform", L"translate(5,6) scale(2)") == S_OK, "transform");
    D2D1_MATRIX_3X2_F m;
    ok(((get_pod_t)SLOT(r, EL_GET_POD))(r, L"transform", POD_MATRIX, &m, sizeof m) == S_OK && m._11 == 2 && m._22 == 2 && m._31 == 5 && m._32 == 6,
       "MATRIX: %g %g %g %g", m._11, m._22, m._31, m._32);
    UINT32 disp = 1;
    ok(((set_pod_t)SLOT(r, EL_SET_POD))(r, L"display", POD_DISPLAY, &disp, 4) == S_OK && str_attr(r, L"display", b, 64) && !wcscmp(b, L"none"), "DISPLAY");
    disp = 7;
    ok(((set_pod_t)SLOT(r, EL_SET_POD))(r, L"display", POD_DISPLAY, &disp, 4) == E_INVALIDARG, "DISPLAY out of range");
    SVG_VIEWBOX vb = { 0, 0, -1, 1 };
    ok(((set_pod_t)SLOT(root, EL_SET_POD))(root, L"viewBox", POD_VIEWBOX, &vb, 16) == E_INVALIDARG, "negative viewBox");
    D2D1_COLOR_F col = { 0, 0.5f, 1, 1 };
    ok(((set_pod_t)SLOT(r, EL_SET_POD))(r, L"color", POD_COLOR, &col, 16) == S_OK && str_attr(r, L"color", b, 64) && !wcscmp(b, L"#0080ff"), "COLOR");
    UINT32 n = 0;
    ok(((value_len_t)SLOT(r, EL_VALUE_LEN))(r, L"color", 0, &n) == S_OK && n == 7, "GetAttributeValueLength: %u", n);
    ok(((specified_t)SLOT(r, EL_SPECIFIED))(r, L"width", &inh) && !inh, "IsAttributeSpecified");
    ok(set_str(r, L"fill", L"inherit") == S_OK && ((specified_t)SLOT(r, EL_SPECIFIED))(r, L"fill", &inh) && inh, "inherit");
    UINT32 count = ((u32_t)SLOT(r, EL_SPEC_COUNT))(r);
    ok(count == 7, "GetSpecifiedAttributeCount: %u", count);
    ok(((spec_name_t)SLOT(r, EL_SPEC_NAME))(r, 0, b, 64, &inh) == S_OK && !wcscmp(b, L"width"), "GetSpecifiedAttributeName");
    ok(((spec_name_t)SLOT(r, EL_SPEC_NAME))(r, count, b, 64, NULL) == E_INVALIDARG, "GetSpecifiedAttributeName past the end");
    ok(((name_t)SLOT(r, EL_REMOVE_ATTR))(r, L"width") == S_OK && !((specified_t)SLOT(r, EL_SPECIFIED))(r, L"width", NULL), "RemoveAttribute");
    ok(((name_t)SLOT(r, EL_REMOVE_ATTR))(r, L"x") == S_OK, "RemoveAttribute(not specified)");
    ok(((name_t)SLOT(r, EL_REMOVE_ATTR))(r, L"nope") == E_INVALIDARG, "RemoveAttribute(unknown)");
    ok(((set_text_t)SLOT(r, EL_SET_TEXT))(r, L"x", 1) == E_INVALIDARG, "SetTextValue on a <rect>");

    /* object attributes: a paint set from a string is a live object */
    ok(set_str(r, L"fill", L"rgb(255, 0, 0)") == S_OK, "fill from a string");
    void *paint = NULL;
    ok(((get_obj_t)SLOT(r, EL_GET_OBJ))(r, L"fill", &IID_SvgPaint, &paint) == S_OK && paint, "GetAttributeValue(paint)");
    if (paint) {
        D2D1_COLOR_F c = { 9, 9, 9, 9 };
        ((get_color_t)SLOT(paint, PA_GET_COLOR))(paint, &c);
        ok(((u32_t)SLOT(paint, PA_GET_TYPE))(paint) == 1 && c.r == 1 && c.g == 0 && c.b == 0 && c.a == 1, "paint colour");
        o = NULL;
        ((void_pp_t)SLOT(paint, AT_ELEMENT))(paint, &o);
        ok(o == r, "GetElement");
        if (o) REL(o);
        D2D1_COLOR_F blue = { 0, 0, 1, 1 };
        ((set_color_t)SLOT(paint, PA_SET_COLOR))(paint, &blue);
        ok(str_attr(r, L"fill", b, 64) && !wcscmp(b, L"#0000ff"), "the element sees the change: %ls", b);
        void *other = child(root, L"circle");
        ok(((set_obj_t)SLOT(other, EL_SET_OBJ))(other, L"fill", paint) == E_INVALIDARG, "a paint set on another element");
        void *clone = NULL;
        ok(((hr_p_t)SLOT(paint, AT_CLONE))(paint, &clone) == S_OK && clone, "Clone");
        o = GARBAGE;
        ((void_pp_t)SLOT(clone, AT_ELEMENT))(clone, &o);
        ok(!o, "a clone is on no element");
        ok(((set_obj_t)SLOT(other, EL_SET_OBJ))(other, L"stroke", clone) == S_OK, "SetAttributeValue(clone)");
        ok(((set_obj_t)SLOT(other, EL_SET_OBJ))(other, L"points", clone) == E_INVALIDARG, "a paint for points");
        REL(clone); REL(other); REL(paint);
    }
    ok(((get_obj_t)SLOT(r, EL_GET_OBJ))(r, L"fill", &IID_SvgPoints, &o) == E_NOINTERFACE, "the wrong interface");
    ok(((get_obj_t)SLOT(r, EL_GET_OBJ))(r, L"width", &IID_SvgAttribute, &o) == E_INVALIDARG, "not an object attribute");
    REL(r); REL(root); REL(doc);
}

static void test_objects(void)
{
    void *doc = make_doc(NULL, 32, 32, NULL);
    if (!doc) return;
    void *o = GARBAGE;
    WCHAR b[64];
    D2D1_COLOR_F red = { 1, 0, 0, 1 };
    /* Win11 26100: the id is optional for the URI types */
    ok(((paint_t)SLOT(doc, DOC_PAINT))(doc, 3, &red, NULL, &o) == S_OK && o && o != GARBAGE, "CreatePaint(URI, no id)");
    if (o && o != GARBAGE) REL(o);
    ok(((paint_t)SLOT(doc, DOC_PAINT))(doc, 1, NULL, NULL, &o) == E_INVALIDARG, "CreatePaint(COLOR, no colour)");
    ok(((paint_t)SLOT(doc, DOC_PAINT))(doc, 7, &red, L"x", &o) == E_INVALIDARG, "CreatePaint(bad type)");
    void *p = NULL;
    ok(((paint_t)SLOT(doc, DOC_PAINT))(doc, 5, &red, L"grad", &p) == S_OK && p, "CreatePaint(URI_COLOR)");
    if (p) {
        ok(((u32_t)SLOT(p, PA_ID_LEN))(p) == 4 && ((str_n_t)SLOT(p, PA_GET_ID))(p, b, 64) == S_OK && !wcscmp(b, L"grad"), "GetId");
        ok(((str_n_t)SLOT(p, PA_GET_ID))(p, b, 4) == INSUFFICIENT, "GetId(short)");
        ok(((hr_u32_t)SLOT(p, PA_SET_TYPE))(p, 9) == E_INVALIDARG, "SetPaintType(bad)");
        void *root = root_of(doc);
        ok(((set_obj_t)SLOT(root, EL_SET_OBJ))(root, L"fill", p) == S_OK && str_attr(root, L"fill", b, 64) && !wcscmp(b, L"url(#grad) #ff0000"),
           "URI_COLOR text: %ls", b);
        o = GARBAGE;
        ok(IUnknown_QueryInterface((IUnknown *)p, &IID_SvgAttribute, &o) == S_OK && o == p, "QI(ID2D1SvgAttribute)");
        if (o == p) REL(o);
        REL(root); REL(p);
    }
    /* dashes */
    SVG_LENGTH dl[2] = { { 1, 0 }, { 50, 1 } }, got[3];
    float fd[2] = { 3, 4 }, ff[3];
    void *da = NULL;
    ok(((arr_t)SLOT(doc, DOC_DASHES))(doc, dl, 2, &da) == S_OK && da, "CreateStrokeDashArray");
    if (da) {
        void *q = NULL;
        ok(IUnknown_QueryInterface((IUnknown *)da, &IID_SvgDashes, &q) == S_OK && q == da, "QI(ID2D1SvgStrokeDashArray)");
        if (q) REL(q);
        ok(((upd_t)SLOT(da, DA_UPDATE_F))(da, fd, 1, 2) == S_OK && ((u32_t)SLOT(da, DA_COUNT))(da) == 3, "UpdateDashes(FLOAT) appends");
        ok(((upd_t)SLOT(da, DA_UPDATE_F))(da, fd, 1, 5) == E_INVALIDARG, "UpdateDashes past the end");
        SVG_LENGTH neg = { -1, 0 };
        ok(((upd_t)SLOT(da, DA_UPDATE_LEN))(da, &neg, 1, 0) == E_INVALIDARG, "a negative dash");
        ok(((get_arr_t)SLOT(da, DA_GET_LEN))(da, got, 3, 0) == S_OK && got[1].value == 50 && got[1].units == 1 && got[2].value == 3, "GetDashes(LENGTH)");
        ok(((get_arr_t)SLOT(da, DA_GET_F))(da, ff, 2, 1) == S_OK && ff[0] == 50 && ff[1] == 3, "GetDashes(FLOAT)");
        ok(((get_arr_t)SLOT(da, DA_GET_F))(da, ff, 3, 1) == E_INVALIDARG, "GetDashes past the end");
        ok(((hr_u32_t)SLOT(da, DA_REMOVE))(da, 4) == E_INVALIDARG && ((hr_u32_t)SLOT(da, DA_REMOVE))(da, 1) == S_OK && ((u32_t)SLOT(da, DA_COUNT))(da) == 2,
           "RemoveDashesAtEnd");
        REL(da);
    }
    /* points */
    D2D1_POINT_2F pts[3] = { { 1, 2 }, { 3, 4 }, { 5, 6 } }, pg[3];
    void *pc = NULL;
    ok(((arr_t)SLOT(doc, DOC_POINTS))(doc, pts, 3, &pc) == S_OK && pc && ((u32_t)SLOT(pc, PT_COUNT))(pc) == 3, "CreatePointCollection");
    if (pc) {
        ok(((get_arr_t)SLOT(pc, PT_GET))(pc, pg, 2, 1) == S_OK && pg[0].x == 3 && pg[1].y == 6, "GetPoints");
        ok(((hr_u32_t)SLOT(pc, PT_REMOVE))(pc, 1) == S_OK && ((u32_t)SLOT(pc, PT_COUNT))(pc) == 2, "RemovePointsAtEnd");
        ok(((upd_t)SLOT(pc, PT_UPDATE))(pc, NULL, 1, 0) == E_INVALIDARG, "UpdatePoints(NULL)");
        REL(pc);
    }
    ok(((arr_t)SLOT(doc, DOC_POINTS))(doc, NULL, 2, &o) == E_INVALIDARG, "CreatePointCollection(NULL, 2)");
    /* path data and its geometry */
    float data[] = { 0, 0, 10, 0, 10, 10 };
    UINT32 cmds[] = { 1, 3, 3, 0 }, bad = 19;
    void *pd = NULL, *geom = NULL;
    ok(((path_t)SLOT(doc, DOC_PATH))(doc, data, 6, &bad, 1, &o) == E_INVALIDARG, "CreatePathData(bad command)");
    ok(((path_t)SLOT(doc, DOC_PATH))(doc, data, 6, cmds, 4, &pd) == S_OK && pd, "CreatePathData");
    if (pd) {
        ok(((u32_t)SLOT(pd, PD_DATA_COUNT))(pd) == 6 && ((u32_t)SLOT(pd, PD_CMD_COUNT))(pd) == 4, "counts");
        ok(((geom_t)SLOT(pd, PD_GEOMETRY))(pd, 2, &geom) == E_INVALIDARG, "CreatePathGeometry(bad fill mode)");
        ok(((geom_t)SLOT(pd, PD_GEOMETRY))(pd, D2D1_FILL_MODE_WINDING, &geom) == S_OK && geom, "CreatePathGeometry");
        if (geom) {
            D2D1_RECT_F rb = { 0 };
            ok(ID2D1Geometry_GetBounds((ID2D1Geometry *)geom, NULL, &rb) == S_OK && rb.left == 0 && rb.top == 0 && rb.right == 10 && rb.bottom == 10,
               "bounds %g %g %g %g", rb.left, rb.top, rb.right, rb.bottom);
            REL(geom);
        }
        void *root = root_of(doc), *path = child(root, L"path");
        ok(((set_obj_t)SLOT(path, EL_SET_OBJ))(path, L"d", pd) == S_OK && str_attr(path, L"d", b, 64) && !wcscmp(b, L"M0 0L10 0L10 10Z"), "d text: %ls", b);
        REL(path); REL(root); REL(pd);
    }
    /* path data parsed from text: relative commands, implicit linetos, smooth curves, arcs with packed flags */
    void *root = root_of(doc), *path = child(root, L"path");
    ok(set_str(path, L"d", L"m10 10 5 0 0 5h-5zM0 0C0 10 10 10 10 0s10-10 20 0Q25 5 30 0t10 0A5 5 0 0110 0") == S_OK, "path text");
    ok(set_str(path, L"d", L"M 0 0 L") == E_INVALIDARG, "incomplete path text");
    pd = NULL;
    if (((get_obj_t)SLOT(path, EL_GET_OBJ))(path, L"d", &IID_SvgPathData, &pd) == S_OK) {
        UINT32 c[16] = { 0 };
        ok(((u32_t)SLOT(pd, PD_CMD_COUNT))(pd) == 11 && ((get_arr_t)SLOT(pd, PD_GET_CMDS))(pd, c, 11, 0) == S_OK && c[0] == 2 && c[1] == 4 && c[2] == 4
           && c[3] == 12 && c[4] == 0 && c[5] == 1 && c[7] == 16 && c[10] == 9, "commands %u %u %u %u %u %u %u %u", c[0], c[1], c[2], c[3], c[4], c[5], c[7], c[10]);
        ok(((geom_t)SLOT(pd, PD_GEOMETRY))(pd, 0, &geom) == S_OK, "geometry of curves and arcs");
        if (geom) {
            D2D1_RECT_F rb = { 0 };
            ID2D1Geometry_GetBounds((ID2D1Geometry *)geom, NULL, &rb);
            ok(rb.left > -0.01f && rb.right > 39.9f && rb.right < 40.1f && rb.top < -4 && rb.bottom > 7, "bounds %g %g %g %g", rb.left, rb.top, rb.right, rb.bottom);
            REL(geom);
        }
        REL(pd);
    }
    REL(path); REL(root); REL(doc);
}

/* ---- XML out and back in ---- */
static void test_serialize(void)
{
    void *doc = make_doc("<svg xmlns='http://www.w3.org/2000/svg' xmlns:xlink='http://www.w3.org/1999/xlink' viewBox='0 0 10 10'>"
                         "<title>a &amp; b</title><rect id='r' fill='red' width='4' height='4'/>"
                         "<use xlink:href='#r' x='5'/><polygon points='0,0 1,0 1,1'/></svg>", 10, 10, NULL);
    if (!doc) return;
    char *s = serialize(doc, NULL), first[4096];
    strcpy(first, s);
    /* Win11 26100: attributes, then both namespaces; no empty-element tags, children on CRLF lines indented by two */
    ok(strstr(s, "<svg viewBox=\"0 0 10 10\" xmlns=\"http://www.w3.org/2000/svg\" xmlns:xlink=\"http://www.w3.org/1999/xlink\">\r\n  <title>") == s,
       "root: %s", s);
    ok(strstr(s, "\r\n  </rect>\r\n") && strstr(s, "\r\n</svg>") && !strstr(s, "/>"), "layout: %s", s);
    ok(strstr(s, "<title>a &amp; b</title>") && strstr(s, "fill=\"#ff0000\"") && strstr(s, "xlink:href=\"#r\"") && strstr(s, "points=\"0,0 1,0 1,1\""),
       "content: %s", s);
    /* round trip: the same text again */
    void *doc2 = make_doc(first, 10, 10, NULL);
    if (doc2) { ok(!strcmp(serialize(doc2, NULL), first), "round trip: %s", serialize(doc2, NULL)); REL(doc2); }
    /* a subtree, and Deserialize into a free element */
    void *r = find(doc, L"r");
    ok(!strcmp(serialize(doc, r), "<rect id=\"r\" fill=\"#ff0000\" width=\"4\" height=\"4\" xmlns=\"http://www.w3.org/2000/svg\" "
                                  "xmlns:xlink=\"http://www.w3.org/1999/xlink\">\r\n</rect>"), "subtree: %s", serialize(doc, r));
    IStream *st = stream_of("<g xmlns='http://www.w3.org/2000/svg'><circle r='2'/></g>");
    void *sub = NULL, *o = GARBAGE;
    ok(((hr_pp_t)SLOT(doc, DOC_DESERIALIZE))(doc, st, &sub) == S_OK && tag_is(sub, L"g"), "Deserialize");
    IStream_Release(st);
    if (sub) {
        ((void_pp_t)SLOT(sub, EL_PARENT))(sub, &o);
        ok(!o, "a deserialised subtree has no parent");
        void *root = root_of(doc);
        ok(((hr_p_t)SLOT(root, EL_APPEND))(root, sub) == S_OK, "and can be appended");
        REL(root);
        REL(sub);
    }
    st = stream_of("<<<");
    o = GARBAGE;
    ok(FAILED(((hr_pp_t)SLOT(doc, DOC_DESERIALIZE))(doc, st, &o)) && !o, "Deserialize(bad XML)");
    IStream_Release(st);
    ok(((hr_pp_t)SLOT(doc, DOC_SERIALIZE))(doc, NULL, NULL) == E_INVALIDARG, "Serialize(NULL)");
    ok(((hr_pp_t)SLOT(doc, DOC_DESERIALIZE))(doc, NULL, &o) == E_INVALIDARG, "Deserialize(NULL)");
    REL(r); REL(doc);
}

/* ---- drawing ---- */
static void readback(void)
{
    ID3D11DeviceContext_CopyResource(ctx, (ID3D11Resource *)staging, (ID3D11Resource *)tex);
    D3D11_MAPPED_SUBRESOURCE m;
    memset(pix, 0xcc, sizeof pix);
    if (SUCCEEDED(ID3D11DeviceContext_Map(ctx, (ID3D11Resource *)staging, 0, D3D11_MAP_READ, 0, &m))) {
        for (int y = 0; y < W; y++) memcpy(pix + y * W, (BYTE *)m.pData + y * m.RowPitch, W * 4);
        ID3D11DeviceContext_Unmap(ctx, (ID3D11Resource *)staging, 0);
    }
}
static int near_px(DWORD a, DWORD b, int tol)
{
    for (int s = 0; s < 32; s += 8) if (abs((int)(a >> s & 255) - (int)(b >> s & 255)) > tol) return 0;
    return 1;
}
#define ok_px(x, y, want, what) do { DWORD g_ = pix[(y) * W + (x)], w_ = (want); \
    ok(near_px(g_, w_, 3), "%s: pixel (%d,%d) = %08lx, want %08lx", what, x, y, (unsigned long)g_, (unsigned long)w_); } while (0)
static HRESULT draw(ID2D1DeviceContext *c, void *doc)
{
    D2D1_COLOR_F white = { 1, 1, 1, 1 };
    ID2D1RenderTarget_BeginDraw(RT(c));
    ID2D1RenderTarget_Clear(RT(c), &white);
    ((draw_doc_t)SLOT(c, DC6_BASE + DC5_DRAW_SVG))(c, doc);
    HRESULT hr = ID2D1RenderTarget_EndDraw(RT(c), NULL, NULL);
    readback();
    return hr;
}
static void test_draw(void)
{
    void *doc = make_doc("<svg xmlns='http://www.w3.org/2000/svg' xmlns:xlink='http://www.w3.org/1999/xlink' viewBox='0 0 32 32'>"
                         "<defs><rect id='r' width='4' height='4' fill='blue'/></defs>"
                         "<rect width='16' height='16' fill='#ff0000'/>"
                         "<circle cx='24' cy='8' r='6' fill='lime'/>"
                         "<path d='M0 16 H16 V32 H0 Z' fill='yellow'/>"
                         "<g transform='translate(16,16)'><rect width='8' height='8' fill='#00ffff'/></g>"
                         "<use xlink:href='#r' x='26' y='26'/>"
                         "<rect x='24' y='16' width='8' height='8' fill='black' opacity='0.5'/>"
                         "<rect x='16' y='26' width='4' height='4' fill='black' display='none'/>"
                         "<rect x='20' y='26' width='4' height='4' fill='none' stroke='#0000ff' stroke-width='2'/>"
                         "<g id='loop'><use href='#loop'/></g></svg>", W, W, NULL);
    if (!doc) return;
    D2D1_MATRIX_3X2_F id = { { { 1, 0, 0, 1, 0, 0 } } }, after;
    ID2D1RenderTarget_SetTransform(RT(dc), &id);
    ok(draw(dc, doc) == S_OK, "DrawSvgDocument");
    ok_px(4, 4, 0xffff0000, "rect");
    ok_px(2, 2, 0xffff0000, "<defs> is not drawn");
    ok_px(24, 8, 0xff00ff00, "circle");
    ok_px(4, 20, 0xffffff00, "path");
    ok_px(20, 20, 0xff00ffff, "translated group");
    ok_px(27, 27, 0xff0000ff, "use");
    ok_px(28, 18, 0xff7f7f7f, "opacity");
    ok_px(17, 27, 0xffffffff, "display:none");
    ok_px(20, 28, 0xff0000ff, "stroke");
    ok_px(22, 28, 0xffffffff, "stroke has no fill");
    ID2D1RenderTarget_GetTransform(RT(dc), &after);
    ok(!memcmp(&after, &id, sizeof id), "the transform is restored");
    REL(doc);

    /* viewBox scaling (x2) and a gradient */
    doc = make_doc("<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 16 16'>"
                   "<linearGradient id='lg'><stop offset='0' stop-color='black'/><stop offset='1' stop-color='white'/></linearGradient>"
                   "<rect x='8' width='8' height='8' fill='blue'/><rect y='8' width='16' height='8' fill='url(#lg) red'/>"
                   "<rect x='0' y='0' width='4' height='4' fill='url(#missing) lime'/></svg>", W, W, NULL);
    if (doc) {
        ok(draw(dc, doc) == S_OK, "DrawSvgDocument (viewBox)");
        ok_px(24, 4, 0xff0000ff, "scaled rect");
        ok_px(12, 4, 0xffffffff, "outside the scaled rect");
        ok_px(4, 4, 0xff00ff00, "a missing paint server falls back");
        DWORD l = pix[24 * W + 2] & 255, rr = pix[24 * W + 29] & 255;
        ok(l < 40 && rr > 215, "gradient: %lu .. %lu", (unsigned long)l, (unsigned long)rr);
        REL(doc);
    }

    /* <use> fan-out: 10 uses of 10 uses ... nine levels deep is 10^9 rects from 1 KB; the draw budget ends it
       (fill none: the test times the visits, not the rasteriser) */
    char fan[2048], *q = fan;
    q += sprintf(q, "<svg xmlns='http://www.w3.org/2000/svg'><defs><g id='a0'><rect width='1' height='1' fill='none'/></g>");
    for (int i = 1; i <= 9; i++) {
        q += sprintf(q, "<g id='a%d'>", i);
        for (int j = 0; j < 10; j++) q += sprintf(q, "<use href='#a%d'/>", i - 1);
        q += sprintf(q, "</g>");
    }
    sprintf(q, "</defs><use href='#a9'/></svg>");
    doc = make_doc(fan, W, W, NULL);
    if (doc) {
        ULONGLONG t0 = GetTickCount64();
        ok(draw(dc, doc) == S_OK, "DrawSvgDocument (<use> fan-out)");
        ULONGLONG ms = GetTickCount64() - t0;
        ok(ms < 30000, "<use> fan-out returns promptly: %llu ms", ms);
        REL(doc);
    }

    /* not a document, and another factory's document */
    ok(draw(dc, NULL) == E_INVALIDARG, "DrawSvgDocument(NULL)");
    void *f2 = NULL, *dev2 = NULL;
    ID2D1DeviceContext *dc2 = NULL;
    if (SUCCEEDED(D2D1CreateFactory(D2D1_FACTORY_TYPE_MULTI_THREADED, &IID_Factory7, NULL, &f2))
        && SUCCEEDED(ID2D1Factory1_CreateDevice((ID2D1Factory1 *)f2, dxgi, (ID2D1Device **)&dev2))
        && SUCCEEDED(ID2D1Device_CreateDeviceContext((ID2D1Device *)dev2, D2D1_DEVICE_CONTEXT_OPTIONS_NONE, &dc2))) {
        D2D1_SIZE_F vp = { 4, 4 };
        void *doc2 = NULL;
        HRESULT hr = ((create_doc_t)SLOT(dc2, DC6_BASE + DC5_CREATE_SVG))(dc2, NULL, vp, &doc2);
        ok(hr == S_OK, "the other factory's document: %#lx", hr);
        if (doc2) { ok(draw(dc, doc2) == WRONG_FACTORY, "DrawSvgDocument(another factory's)"); REL(doc2); }
    }
    if (dc2) REL(dc2);
    if (dev2) REL(dev2);
    if (f2) ok(REL(f2) == 0, "nothing keeps the other factory");
}

static void setup(void)
{
    ID3D11Device_QueryInterface(dev, &IID_IDXGIDevice, (void **)&dxgi);
    HRESULT hr = ID2D1Factory1_CreateDevice((ID2D1Factory1 *)factory, dxgi, (ID2D1Device **)&device);
    ok(hr == S_OK && device, "CreateDevice: %#lx", hr);
    if (!device) return;
    hr = ID2D1Device_CreateDeviceContext((ID2D1Device *)device, D2D1_DEVICE_CONTEXT_OPTIONS_NONE, &dc);
    ok(hr == S_OK && dc, "CreateDeviceContext: %#lx", hr);
    if (!dc) return;
    D3D11_TEXTURE2D_DESC d = { W, W, 1, 1, DXGI_FORMAT_B8G8R8A8_UNORM, { 1, 0 }, D3D11_USAGE_DEFAULT, D3D11_BIND_RENDER_TARGET | D3D11_BIND_SHADER_RESOURCE, 0, 0 };
    ID3D11Device_CreateTexture2D(dev, &d, NULL, &tex);
    d.Usage = D3D11_USAGE_STAGING; d.BindFlags = 0; d.CPUAccessFlags = D3D11_CPU_ACCESS_READ;
    ID3D11Device_CreateTexture2D(dev, &d, NULL, &staging);
    IDXGISurface *surf = NULL;
    ID3D11Texture2D_QueryInterface(tex, &IID_IDXGISurface, (void **)&surf);
    D2D1_BITMAP_PROPERTIES1 bp = { { DXGI_FORMAT_B8G8R8A8_UNORM, D2D1_ALPHA_MODE_PREMULTIPLIED }, 96, 96, D2D1_BITMAP_OPTIONS_TARGET | D2D1_BITMAP_OPTIONS_CANNOT_DRAW, NULL };
    hr = ID2D1DeviceContext_CreateBitmapFromDxgiSurface(dc, surf, &bp, &target);
    ok(hr == S_OK, "CreateBitmapFromDxgiSurface: %#lx", hr);
    ID2D1DeviceContext_SetTarget(dc, (ID2D1Image *)target);
    IDXGISurface_Release(surf);
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc < 2 || strcmp(argv[1], "nogpu")) {
        D3D_FEATURE_LEVEL fl;
        PFN_D3D11_CREATE_DEVICE create = (PFN_D3D11_CREATE_DEVICE)(void *)GetProcAddress(LoadLibraryA("d3d11.dll"), "D3D11CreateDevice");
        HRESULT hr = !create ? E_FAIL : create(NULL, D3D_DRIVER_TYPE_HARDWARE, NULL, D3D11_CREATE_DEVICE_BGRA_SUPPORT, NULL, 0, D3D11_SDK_VERSION, &dev, &fl, &ctx);
        ok(hr == S_OK, "D3D11CreateDevice: %#lx", hr);
        if (SUCCEEDED(hr)) hr = D2D1CreateFactory(D2D1_FACTORY_TYPE_SINGLE_THREADED, &IID_Factory7, NULL, &factory);
        if (SUCCEEDED(hr)) {
            setup();
            if (target) {
                test_create();
                test_dom();
                test_attributes();
                test_objects();
                test_serialize();
                test_draw();
                REL(target);
            }
            if (dc) ok(REL(dc) == 0, "nothing keeps the context");
            if (device) ok(REL(device) == 0, "nothing keeps the device");
            if (tex) ID3D11Texture2D_Release(tex);
            if (staging) ID3D11Texture2D_Release(staging);
            ok(REL(factory) == 0, "nothing keeps the factory");
        }
        if (dxgi) IDXGIDevice_Release(dxgi);
        if (ctx) ID3D11DeviceContext_Release(ctx);
        if (dev) ID3D11Device_Release(dev);
    }
    printf("%d checks, %d failures\n%s\n", checks, failures, failures ? "D2D1 SVG FAIL" : "D2D1 SVG OK");
    return failures ? 1 : 0;
}
