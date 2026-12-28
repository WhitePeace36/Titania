/*
 * Bug Hunt 22 Slice 4 (COM/OLE/Shell/WinRT) regression test (test_h22_s4_1440); "test.exe <sel>" runs all/core/1..8/8a..8d.
 *   1. shell32: SHCreateShellItemArrayFromDataObject / SHGetItemFromDataObject fall back to CF_HDROP (wide and ANSI)
 *   2. propsys: WinRTPropertyValueToPropVariant probes AddRef and the getter's slot, and the guest's Boolean/String arrays
 *   3. ole32: IRunningObjectTable::GetObject of a freed (corrupt) entry is MK_E_UNAVAILABLE, takes/drops no reference
 *   4. urlmon: UrlMoniker::BindToStorage/BindToObject probe IUri::GetScheme (slot 24), not GetProperties (slot 26)
 *   5. shlwapi: SHLoadIndirectString with a %VAR% expanding past 1024 WCHARs keeps the module path
 *   6. shlwapi: UrlEscapeW keeps a file://localhost.example.com UNC host (only a full "localhost" host goes)
 *   7. SEH/probes: EnumAdvise with a freed sink lists it as NULL; a raising IStream::Write unwinds MemoryPropertyStore::Save
 *   8. no artificial caps: IPicture save > 64 MiB, CryptographicBuffer > 64 MiB, ImageList atlas/Read > 32768 px,
 *      ORPC [out] conformant array > 256 MiB (IEnumVARIANT::Next through an out-of-process proxy)
 */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <ole2.h>
#include <olectl.h>
#include <shlobj.h>
#include <shobjidl.h>
#include <propsys.h>
#include <shlwapi.h>
#include <urlmon.h>
#include <commctrl.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
static void *g_noaccess = NULL;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

/* ---- Dual-arch SEH helper ---- */
struct seh_node {
    volatile LONG asked;
    volatile DWORD code;
};
#ifdef __x86_64__
int seh_call(void (*fn)(void *), void *arg, struct seh_node *n);
extern char seh_call_land[];
__asm__(
    ".text\n.globl seh_call\n.def seh_call; .scl 2; .type 32; .endef\n.seh_proc seh_call\nseh_call:\n"
    "\tsubq $56, %rsp\n\t.seh_stackalloc 56\n\t.seh_endprologue\n\t.seh_handler seh_call_handler, @except, @unwind\n"
    "\tmovq %r8, 32(%rsp)\n\tmovq %rcx, %rax\n\tmovq %rdx, %rcx\n\tcall *%rax\n\txorl %eax, %eax\n"
    ".globl seh_call_land\nseh_call_land:\n\taddq $56, %rsp\n\tretq\n.seh_endproc\n");
__attribute__((used)) EXCEPTION_DISPOSITION seh_call_handler(EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
{
    struct seh_node *n = *(struct seh_node **)((char *)frame + 32);
    if (r->ExceptionFlags & 0x66) return ExceptionContinueSearch;
    InterlockedIncrement(&n->asked);
    n->code = r->ExceptionCode;
    RtlUnwindEx(frame, seh_call_land, r, (void *)1, c, d->HistoryTable);
    return ExceptionContinueSearch;
}
#else
struct seh_frame { struct seh_frame *prev; void *handler; struct seh_node *n; jmp_buf jb; };
static EXCEPTION_DISPOSITION __cdecl seh_call_handler(EXCEPTION_RECORD *r, struct seh_frame *f, CONTEXT *c, void *d)
{
    (void)c; (void)d;
    if (r->ExceptionFlags & 6) return ExceptionContinueSearch;
    InterlockedIncrement(&f->n->asked);
    f->n->code = r->ExceptionCode;
    RtlUnwind(f, NULL, r, 0);
    longjmp(f->jb, 1);
}
static __attribute__((noinline)) int seh_call(void (*fn)(void *), void *arg, struct seh_node *n)
{
    volatile int caught = 0;
    volatile struct seh_frame f;
    f.prev = (struct seh_frame *)__readfsdword(0);
    f.handler = seh_call_handler;
    f.n = n;
    __writefsdword(0, (DWORD)&f);
    if (!setjmp(*(jmp_buf *)&f.jb)) fn(arg); else caught = 1;
    __writefsdword(0, (DWORD)f.prev);
    return caught;
}
#endif

static FARPROC gp(const char *dll, const char *name)
{
    HMODULE m = LoadLibraryA(dll);
    return m ? GetProcAddress(m, name) : NULL;
}

/* a COM object of the test: a vtable of plain function pointers */
typedef struct { void **vtbl; LONG ref; } Obj;
static ULONG WINAPI obj_addref(Obj *o) { return (ULONG)InterlockedIncrement(&o->ref); }
static ULONG WINAPI obj_release(Obj *o) { return (ULONG)InterlockedDecrement(&o->ref); }
static HRESULT WINAPI obj_qi_unk(Obj *o, REFIID r, void **out)
{
    if (IsEqualIID(r, &IID_IUnknown)) { *out = o; obj_addref(o); return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static HRESULT WINAPI ret_notimpl1(void *t, void *a) { (void)t; (void)a; return E_NOTIMPL; }
static HRESULT WINAPI ret_notimpl2(void *t, void *a, void *b) { (void)t; (void)a; (void)b; return E_NOTIMPL; }
static HRESULT WINAPI ret_notimpl3(void *t, void *a, void *b, void *c) { (void)t; (void)a; (void)b; (void)c; return E_NOTIMPL; }

/* ================================================================== 1. CF_HDROP data objects */
static HGLOBAL g_hdrop;
static HRESULT WINAPI do_qi(Obj *o, REFIID r, void **out)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IDataObject)) { *out = o; obj_addref(o); return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static HRESULT WINAPI do_getdata(Obj *o, FORMATETC *f, STGMEDIUM *m)
{
    (void)o;
    if (!g_hdrop || f->cfFormat != CF_HDROP || !(f->tymed & TYMED_HGLOBAL)) return DV_E_FORMATETC;
    SIZE_T n = GlobalSize(g_hdrop);
    HGLOBAL h = GlobalAlloc(GMEM_MOVEABLE, n);
    memcpy(GlobalLock(h), GlobalLock(g_hdrop), n);
    GlobalUnlock(h); GlobalUnlock(g_hdrop);
    m->tymed = TYMED_HGLOBAL; m->hGlobal = h; m->pUnkForRelease = NULL;
    return S_OK;
}
static HRESULT WINAPI do_querygetdata(Obj *o, FORMATETC *f) { (void)o; return g_hdrop && f->cfFormat == CF_HDROP ? S_OK : DV_E_FORMATETC; }
static HRESULT WINAPI do_dadvise(Obj *o, FORMATETC *f, DWORD a, IAdviseSink *s, DWORD *c) { (void)o; (void)f; (void)a; (void)s; (void)c; return OLE_E_ADVISENOTSUPPORTED; }
static void *do_vtbl[] = { do_qi, obj_addref, obj_release, do_getdata, ret_notimpl2, do_querygetdata, ret_notimpl2,
                           ret_notimpl3, ret_notimpl2, do_dadvise, ret_notimpl1, ret_notimpl1 };

static HGLOBAL make_hdrop(const WCHAR *const *paths, int n, BOOL wide)
{
    size_t bytes = sizeof(DROPFILES) + 2;
    for (int i = 0; i < n; i++) bytes += (wcslen(paths[i]) + 1) * 2;
    HGLOBAL h = GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, bytes);
    BYTE *p = GlobalLock(h);
    DROPFILES *df = (DROPFILES *)p;
    df->pFiles = sizeof(DROPFILES);
    df->fWide = wide;
    BYTE *q = p + sizeof(DROPFILES);
    for (int i = 0; i < n; i++) {
        if (wide) { size_t l = (wcslen(paths[i]) + 1) * 2; memcpy(q, paths[i], l); q += l; }
        else q += WideCharToMultiByte(CP_ACP, 0, paths[i], -1, (char *)q, (int)(bytes - (q - p)), NULL, NULL);
    }
    GlobalUnlock(h);
    return h;
}
static BOOL item_is(IShellItem *it, const WCHAR *path)
{
    WCHAR *name = NULL;
    BOOL same = it && SUCCEEDED(IShellItem_GetDisplayName(it, SIGDN_FILESYSPATH, &name)) && name && !lstrcmpiW(name, path);
    CoTaskMemFree(name);
    return same;
}
static void test_hdrop(void)
{
    typedef HRESULT (WINAPI *arr_t)(IDataObject *, REFIID, void **);
    typedef HRESULT (WINAPI *one_t)(IDataObject *, DWORD, REFIID, void **);
    arr_t pArr = (arr_t)gp("shell32.dll", "SHCreateShellItemArrayFromDataObject");
    one_t pOne = (one_t)gp("shell32.dll", "SHGetItemFromDataObject");
    CHECK(pArr && pOne, "shell32 exports");
    if (!pArr || !pOne) return;
    WCHAR tmp[MAX_PATH], a[MAX_PATH], b[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    swprintf(a, MAX_PATH, L"%lsh22s4_a.txt", tmp);
    swprintf(b, MAX_PATH, L"%lsh22s4_b.txt", tmp);
    CloseHandle(CreateFileW(a, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL));
    CloseHandle(CreateFileW(b, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL));
    Obj d = { do_vtbl, 1 };
    const WCHAR *two[] = { a, b };

    g_hdrop = make_hdrop(two, 2, TRUE);
    IShellItemArray *arr = NULL;
    HRESULT hr = pArr((IDataObject *)&d, &IID_IShellItemArray, (void **)&arr);
    CHECK(hr == S_OK && arr, "array from CF_HDROP-only object: 0x%08lx", hr);
    if (arr) {
        DWORD n = 0;
        IShellItem *i0 = NULL, *i1 = NULL;
        CHECK(IShellItemArray_GetCount(arr, &n) == S_OK && n == 2, "count %lu", n);
        IShellItemArray_GetItemAt(arr, 0, &i0);
        IShellItemArray_GetItemAt(arr, 1, &i1);
        CHECK(item_is(i0, a) && item_is(i1, b), "items are the dropped paths");
        if (i0) IShellItem_Release(i0);
        if (i1) IShellItem_Release(i1);
        IShellItemArray_Release(arr);
    }
    IShellItem *it = NULL;
    CHECK(pOne((IDataObject *)&d, DOGIF_ONLY_IF_ONE, &IID_IShellItem, (void **)&it) == E_FAIL && !it, "ONLY_IF_ONE with two files");
    GlobalFree(g_hdrop);

    g_hdrop = make_hdrop(two, 1, FALSE);   /* an ANSI DROPFILES */
    hr = pOne((IDataObject *)&d, DOGIF_ONLY_IF_ONE, &IID_IShellItem, (void **)&it);
    CHECK(hr == S_OK && item_is(it, a), "item from ANSI CF_HDROP: 0x%08lx", hr);
    if (it) IShellItem_Release(it);
    GlobalFree(g_hdrop);

    g_hdrop = NULL;   /* neither format: the IDList's error stays */
    arr = NULL;
    hr = pArr((IDataObject *)&d, &IID_IShellItemArray, (void **)&arr);
    CHECK(hr == DV_E_FORMATETC && !arr, "no format: 0x%08lx", hr);
    CHECK(d.ref == 1, "data object refs %ld", d.ref);
    DeleteFileW(a);
    DeleteFileW(b);
}

/* ================================================================== 2. WinRTPropertyValueToPropVariant */
static const IID IID_IPropertyValue_ = { 0x4bd682dd, 0x7554, 0x40e9, { 0x9a, 0x9b, 0x82, 0x65, 0x4e, 0xde, 0x7e, 0x62 } };
static int32_t g_pv_type;
static UINT32 g_pv_cnt;
static void *g_pv_ptr;
static HRESULT WINAPI pv_qi(Obj *o, REFIID r, void **out)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IPropertyValue_)) { *out = o; obj_addref(o); return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static HRESULT WINAPI pv_get_type(Obj *o, int32_t *t) { (void)o; *t = g_pv_type; return S_OK; }
static HRESULT WINAPI pv_get_int32(Obj *o, int32_t *v) { (void)o; *v = 42; return S_OK; }
static HRESULT WINAPI pv_get_array(Obj *o, UINT32 *n, void **p) { (void)o; *n = g_pv_cnt; *p = g_pv_ptr; return S_OK; }
static HRESULT WINAPI noiface_qi(Obj *o, REFIID r, void **out) { (void)o; (void)r; *out = NULL; return E_NOINTERFACE; }
static void test_winrt_propvalue(void)
{
    typedef HRESULT (WINAPI *conv_t)(void *, PROPVARIANT *);
    conv_t pConv = (conv_t)gp("propsys.dll", "WinRTPropertyValueToPropVariant");
    CHECK(pConv != NULL, "propsys export");
    if (!pConv) return;
    PROPVARIANT pv;

    void *bad_vtbl[] = { noiface_qi, NULL, obj_release };   /* not an IPropertyValue, AddRef missing */
    Obj bad = { bad_vtbl, 1 };
    CHECK(pConv(&bad, &pv) == E_INVALIDARG, "IUnknown without AddRef");

    void *vt[45] = { pv_qi, obj_addref, obj_release, ret_notimpl1, ret_notimpl1, ret_notimpl1, pv_get_type };
    Obj o = { vt, 1 };
    g_pv_type = 4;   /* Int32: GetInt32 (slot 11) missing */
    CHECK(pConv(&o, &pv) == E_INVALIDARG, "missing getter slot");
    vt[11] = pv_get_int32;
    HRESULT hr = pConv(&o, &pv);
    CHECK(hr == S_OK && pv.vt == VT_I4 && pv.lVal == 42, "Int32: 0x%08lx vt %u", hr, pv.vt);

    vt[36] = pv_get_array;   /* GetBooleanArray */
    vt[37] = pv_get_array;   /* GetStringArray */
    g_pv_type = 1035;
    g_pv_cnt = 16; g_pv_ptr = g_noaccess;
    CHECK(pConv(&o, &pv) == E_FAIL, "BooleanArray behind an unreadable pointer");
    g_pv_type = 1036;
    g_pv_cnt = 4;
    CHECK(pConv(&o, &pv) == E_FAIL, "StringArray behind an unreadable pointer");
    g_pv_type = 1035;
    BYTE *bools = CoTaskMemAlloc(3);
    bools[0] = 1; bools[1] = 0; bools[2] = 7;
    g_pv_cnt = 3; g_pv_ptr = bools;
    hr = pConv(&o, &pv);
    CHECK(hr == S_OK && pv.vt == (VT_VECTOR | VT_BOOL) && pv.cabool.cElems == 3 && pv.cabool.pElems[0] == VARIANT_TRUE &&
          pv.cabool.pElems[1] == VARIANT_FALSE && pv.cabool.pElems[2] == VARIANT_TRUE, "BooleanArray: 0x%08lx", hr);
    if (hr == S_OK) PropVariantClear(&pv);
    CHECK(o.ref == 1, "IPropertyValue refs %ld", o.ref);
}

/* ================================================================== 3. ROT entry whose object is gone */
static void test_rot(void)
{
    IRunningObjectTable *rot = NULL;
    IMoniker *mk = NULL;
    CHECK(GetRunningObjectTable(0, &rot) == S_OK && rot, "GetRunningObjectTable");
    CHECK(CreateItemMoniker(L"!", L"h22s4rot", &mk) == S_OK && mk, "CreateItemMoniker");
    if (!rot || !mk) return;
    void *vt[] = { obj_qi_unk, obj_addref, obj_release };
    Obj o = { vt, 1 };
    DWORD cookie = 0;
    HRESULT hr = IRunningObjectTable_Register(rot, 0, (IUnknown *)&o, mk, &cookie);
    CHECK(hr == S_OK, "Register 0x%08lx", hr);
    LONG held = o.ref;
    IUnknown *out = (IUnknown *)1;
    o.vtbl = g_noaccess;   /* the program freed it */
    hr = IRunningObjectTable_GetObject(rot, mk, &out);
    o.vtbl = vt;
    CHECK(hr == MK_E_UNAVAILABLE && !out, "GetObject of a freed object: 0x%08lx %p", hr, out);
    CHECK(o.ref == held, "refs %ld -> %ld", held, o.ref);
    out = NULL;
    CHECK(IRunningObjectTable_GetObject(rot, mk, &out) == S_OK && out == (IUnknown *)&o && o.ref == held + 1, "GetObject when alive");
    if (out == (IUnknown *)&o) IUnknown_Release(out);
    IRunningObjectTable_Revoke(rot, cookie);
    IMoniker_Release(mk);
    IRunningObjectTable_Release(rot);
}

/* ================================================================== 4. UrlMoniker + a program's IUri */
static LONG g_scheme_calls;
static const WCHAR k_url[] = L"file:///C:/h22s4_no_such_dir/none.txt";
static HRESULT WINAPI uri_qi(Obj *o, REFIID r, void **out)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IUri)) { *out = o; obj_addref(o); return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static HRESULT uri_bstr(DWORD prop, BSTR *b)
{
    switch (prop) {
    case Uri_PROPERTY_ABSOLUTE_URI: case Uri_PROPERTY_DISPLAY_URI: case Uri_PROPERTY_RAW_URI: *b = SysAllocString(k_url); return S_OK;
    case Uri_PROPERTY_SCHEME_NAME: *b = SysAllocString(L"file"); return S_OK;
    case Uri_PROPERTY_PATH: case Uri_PROPERTY_PATH_AND_QUERY: *b = SysAllocString(k_url + 7); return S_OK;
    default: *b = SysAllocString(L""); return S_FALSE;
    }
}
static HRESULT WINAPI uri_get_bstr(Obj *o, DWORD prop, BSTR *b, DWORD fl) { (void)o; (void)fl; return uri_bstr(prop, b); }
static HRESULT WINAPI uri_get_len(Obj *o, DWORD prop, DWORD *n, DWORD fl)
{
    BSTR b = NULL;
    HRESULT hr = uri_bstr(prop, &b);
    (void)o; (void)fl;
    *n = SysStringLen(b);
    SysFreeString(b);
    return hr;
}
static HRESULT WINAPI uri_get_dword(Obj *o, DWORD prop, DWORD *v, DWORD fl) { (void)o; (void)fl; *v = prop == Uri_PROPERTY_SCHEME ? URL_SCHEME_FILE : 0; return S_OK; }
static HRESULT WINAPI uri_has(Obj *o, DWORD prop, BOOL *h) { (void)o; *h = prop <= Uri_PROPERTY_SCHEME_NAME || prop == Uri_PROPERTY_SCHEME; return S_OK; }
#define URI_BSTR_GETTER(n, prop) static HRESULT WINAPI uri_g##n(Obj *o, BSTR *b) { (void)o; return uri_bstr(prop, b); }
URI_BSTR_GETTER(0, 0) URI_BSTR_GETTER(1, 1) URI_BSTR_GETTER(2, 2) URI_BSTR_GETTER(3, 3) URI_BSTR_GETTER(4, 4)
URI_BSTR_GETTER(5, 5) URI_BSTR_GETTER(6, 6) URI_BSTR_GETTER(7, 7) URI_BSTR_GETTER(8, 8) URI_BSTR_GETTER(9, 9)
URI_BSTR_GETTER(10, 10) URI_BSTR_GETTER(11, 11) URI_BSTR_GETTER(12, 12) URI_BSTR_GETTER(13, 13) URI_BSTR_GETTER(14, 14)
static HRESULT WINAPI uri_zero(Obj *o, DWORD *v) { (void)o; *v = 0; return S_OK; }
static HRESULT WINAPI uri_scheme(Obj *o, DWORD *v) { (void)o; InterlockedIncrement(&g_scheme_calls); *v = URL_SCHEME_FILE; return S_OK; }
static HRESULT WINAPI uri_equal(Obj *o, IUri *u, BOOL *e) { (void)o; (void)u; *e = FALSE; return S_OK; }
static void *uri_vtbl[28] = { uri_qi, obj_addref, obj_release, uri_get_bstr, uri_get_len, uri_get_dword, uri_has,
    uri_g0, uri_g1, uri_g2, uri_g3, uri_g4, uri_g5, uri_g6, uri_g7, uri_g8, uri_g9, uri_g10, uri_g11, uri_g12, uri_g13, uri_g14,
    uri_zero, uri_zero, uri_scheme, uri_zero, uri_zero, uri_equal };
static void bind_both(void **vt)
{
    typedef HRESULT (WINAPI *cume2_t)(IMoniker *, IUri *, IMoniker **, DWORD);
    cume2_t pCume2 = (cume2_t)gp("urlmon.dll", "CreateURLMonikerEx2");
    CHECK(pCume2 != NULL, "urlmon export");
    if (!pCume2) return;
    Obj u = { vt, 1 };
    IMoniker *mk = NULL;
    HRESULT hr = pCume2(NULL, (IUri *)&u, &mk, URL_MK_UNIFORM);
    CHECK(hr == S_OK && mk, "CreateURLMonikerEx2 0x%08lx", hr);
    if (!mk) return;
    IBindCtx *bc = NULL;
    void *pv = NULL;
    CreateBindCtx(0, &bc);
    if (SUCCEEDED(IMoniker_BindToStorage(mk, bc, NULL, &IID_IStream, &pv)) && pv) IUnknown_Release((IUnknown *)pv);
    pv = NULL;
    if (SUCCEEDED(IMoniker_BindToObject(mk, bc, NULL, &IID_IUnknown, &pv)) && pv) IUnknown_Release((IUnknown *)pv);
    IBindCtx_Release(bc);
    IMoniker_Release(mk);
}
static void test_urlmon(void)
{
    void *vt[28];
    memcpy(vt, uri_vtbl, sizeof vt);
    vt[26] = NULL;   /* GetProperties missing, GetScheme there */
    g_scheme_calls = 0;
    bind_both(vt);
    CHECK(g_scheme_calls >= 2, "GetScheme asked by both binds: %ld", g_scheme_calls);
    memcpy(vt, uri_vtbl, sizeof vt);
    vt[24] = NULL;   /* GetScheme missing, GetProperties there: no call through the null slot */
    bind_both(vt);
}

/* ================================================================== 5. SHLoadIndirectString, long %VAR% */
static void test_indirect_string(void)
{
    WCHAR exe[MAX_PATH], *dir = calloc(4096, sizeof(WCHAR)), in[MAX_PATH], out[64] = { 0 };
    GetModuleFileNameW(NULL, exe, MAX_PATH);
    WCHAR *slash = wcsrchr(exe, L'\\');
    CHECK(slash != NULL, "module path");
    if (!slash || !dir) { free(dir); return; }
    *slash = 0;
    wcscpy(dir, exe);
    while (wcslen(dir) < 1100) wcscat(dir, L"\\.");
    SetEnvironmentVariableW(L"H22S4_LONG", dir);
    swprintf(in, MAX_PATH, L"@%%H22S4_LONG%%\\%ls,-101", slash + 1);
    HRESULT hr = SHLoadIndirectString(in, out, 64, NULL);
    CHECK(hr == S_OK && !wcscmp(out, L"h22s4 ok"), "SHLoadIndirectString(long var): 0x%08lx '%ls'", hr, out);
    SetEnvironmentVariableW(L"H22S4_LONG", NULL);
    free(dir);
}

/* ================================================================== 6. UrlEscapeW, file://localhost* hosts */
static void test_url_escape(void)
{
    WCHAR buf[256];
    DWORD n = 256;
    HRESULT hr = UrlEscapeW(L"file://localhost.example.com/share/a b.txt", buf, &n, 0);
    CHECK(hr == S_OK && !wcscmp(buf, L"file://localhost.example.com/share/a%20b.txt"), "UNC host kept: '%ls'", buf);
    n = 256;
    hr = UrlEscapeW(L"file://localhost/c:/a b.txt", buf, &n, 0);
    CHECK(hr == S_OK && !wcscmp(buf, L"file:///c:/a%20b.txt"), "localhost host dropped: '%ls'", buf);
}

/* ================================================================== 7. freed advise sink; raising IStream::Write */
static HRESULT WINAPI sink_qi(Obj *o, REFIID r, void **out)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IAdviseSink)) { *out = o; obj_addref(o); return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static void WINAPI sink_void1(Obj *o, void *a) { (void)o; (void)a; }
static void WINAPI sink_void2(Obj *o, void *a, void *b) { (void)o; (void)a; (void)b; }
static void WINAPI sink_void0(Obj *o) { (void)o; }
static void test_advise_enum(void)
{
    IDataAdviseHolder *dah = NULL;
    CHECK(CreateDataAdviseHolder(&dah) == S_OK && dah, "CreateDataAdviseHolder");
    if (!dah) return;
    void *vt[] = { sink_qi, obj_addref, obj_release, sink_void2, sink_void2, sink_void1, sink_void0, sink_void0 };
    Obj sink = { vt, 1 };
    Obj d = { do_vtbl, 1 };
    FORMATETC fe = { CF_TEXT, NULL, DVASPECT_CONTENT, -1, TYMED_HGLOBAL };
    DWORD conn = 0;
    CHECK(IDataAdviseHolder_Advise(dah, (IDataObject *)&d, &fe, 0, (IAdviseSink *)&sink, &conn) == S_OK, "Advise");
    LONG held = sink.ref;
    IEnumSTATDATA *en = NULL;
    sink.vtbl = g_noaccess;   /* the program freed it */
    HRESULT hr = IDataAdviseHolder_EnumAdvise(dah, &en);
    sink.vtbl = vt;
    CHECK(hr == S_OK && en, "EnumAdvise with a freed sink: 0x%08lx", hr);
    if (en) {
        STATDATA sd = { 0 };
        ULONG got = 0;
        hr = IEnumSTATDATA_Next(en, 1, &sd, &got);
        CHECK(hr == S_OK && got == 1 && sd.pAdvSink == NULL && sd.dwConnection == conn, "the freed sink is listed as NULL");
        IEnumSTATDATA_Release(en);
    }
    CHECK(sink.ref == held, "sink refs %ld -> %ld", held, sink.ref);
    IDataAdviseHolder_Unadvise(dah, conn);
    IDataAdviseHolder_Release(dah);
}

static HRESULT WINAPI stm_qi(Obj *o, REFIID r, void **out)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_ISequentialStream) || IsEqualIID(r, &IID_IStream)) { *out = o; obj_addref(o); return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static HRESULT WINAPI stm_raise_write(Obj *o, const void *p, ULONG n, ULONG *w) { (void)o; (void)p; (void)n; (void)w; RaiseException(0xE0D22004u, 0, 0, NULL); return E_FAIL; }
static HRESULT WINAPI stm_seek(Obj *o, LARGE_INTEGER a, DWORD b, ULARGE_INTEGER *c) { (void)o; (void)a; (void)b; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI stm_setsize(Obj *o, ULARGE_INTEGER a) { (void)o; (void)a; return E_NOTIMPL; }
static HRESULT WINAPI stm_copyto(Obj *o, IStream *s, ULARGE_INTEGER a, ULARGE_INTEGER *b, ULARGE_INTEGER *c) { (void)o; (void)s; (void)a; (void)b; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI stm_revert(Obj *o) { (void)o; return E_NOTIMPL; }
static HRESULT WINAPI stm_lock(Obj *o, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD c) { (void)o; (void)a; (void)b; (void)c; return E_NOTIMPL; }
static void *raise_stm_vtbl[] = { stm_qi, obj_addref, obj_release, ret_notimpl3, stm_raise_write, stm_seek, stm_setsize, stm_copyto,
                                  ret_notimpl1, stm_revert, stm_lock, stm_lock, ret_notimpl2, ret_notimpl1 };
struct save_ctx { IPersistStream *ps; IStream *stm; HRESULT hr; };
static void save_wrap(void *p) { struct save_ctx *c = p; c->hr = IPersistStream_Save(c->ps, c->stm, TRUE); }
static void test_raising_save(void)
{
    typedef HRESULT (WINAPI *create_t)(REFIID, void **);
    create_t pCreate = (create_t)gp("propsys.dll", "PSCreateMemoryPropertyStore");
    IPropertyStore *store = NULL;
    CHECK(pCreate && pCreate(&IID_IPropertyStore, (void **)&store) == S_OK && store, "PSCreateMemoryPropertyStore");
    if (!store) return;
    PROPERTYKEY key = { { 0xf29f85e0, 0x4ff9, 0x1068, { 0xab, 0x91, 0x08, 0x00, 0x2b, 0x27, 0xb3, 0xd9 } }, 2 };
    PROPVARIANT v;
    PropVariantInit(&v);
    v.vt = VT_LPWSTR;
    v.pwszVal = L"h22s4";
    CHECK(IPropertyStore_SetValue(store, &key, &v) == S_OK, "SetValue");
    IPersistStream *ps = NULL;
    CHECK(IPropertyStore_QueryInterface(store, &IID_IPersistStream, (void **)&ps) == S_OK && ps, "IPersistStream");
    if (ps) {
        Obj stm = { raise_stm_vtbl, 1 };
        struct save_ctx c = { ps, (IStream *)&stm, S_OK };
        struct seh_node sn = { 0, 0 };
        CHECK(seh_call(save_wrap, &c, &sn) == 1 && sn.code == 0xE0D22004u, "the raising Write unwound Save");
        IStream *mem = NULL;
        CreateStreamOnHGlobal(NULL, TRUE, &mem);
        CHECK(mem && IPersistStream_Save(ps, mem, TRUE) == S_OK, "Save works afterwards");
        if (mem) IStream_Release(mem);
        IPersistStream_Release(ps);
    }
    IPropertyStore_Release(store);
}

/* review fixes 1, 2, 5: UIA GetPropertyValue SEH unwind (heap VARIANT + child_hn), DoDragDrop drag-image Release SEH, advise SendOn* SEH */
static const IID IID_IRawElementProviderSimple_ = { 0xd6dd68d1, 0x86fd, 0x4332, { 0x86, 0x66, 0x9a, 0xbe, 0xde, 0xa2, 0xd2, 0x4c } };
static Obj g_uia_sub;
static BOOL g_uia_raise_rel;
static ULONG WINAPI uia_rel_maybe_raise(Obj *o)
{
    ULONG r = obj_release(o);
    if (g_uia_raise_rel) { g_uia_raise_rel = FALSE; RaiseException(0xE0D22011u, 0, 0, NULL); }
    return r;
}
static HRESULT WINAPI uia_qi(Obj *o, REFIID r, void **out)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IRawElementProviderSimple_)) { *out = o; obj_addref(o); return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static HRESULT WINAPI uia_opts(Obj *o, int *v) { (void)o; *v = 2; return S_OK; }
static HRESULT WINAPI uia_pat(Obj *o, int id, IUnknown **p) { (void)o; (void)id; *p = NULL; return S_OK; }
static HRESULT WINAPI uia_prop_main(Obj *o, int id, VARIANT *v)
{
    (void)o;
    if (id == 30018 /* LabeledBy */) {
        obj_addref(&g_uia_sub);
        v->vt = VT_UNKNOWN;
        v->punkVal = (IUnknown *)&g_uia_sub;
        g_uia_raise_rel = TRUE;   /* raise inside sub_prov Release after child_hn is made */
        return S_OK;
    }
    v->vt = VT_EMPTY;
    return S_OK;
}
static HRESULT WINAPI uia_prop_sub(Obj *o, int id, VARIANT *v) { (void)o; (void)id; v->vt = VT_EMPTY; return S_OK; }
static HRESULT WINAPI uia_host(Obj *o, void **p) { (void)o; *p = NULL; return S_OK; }
static void *uia_main_vtbl[] = { uia_qi, obj_addref, obj_release, uia_opts, uia_pat, uia_prop_main, uia_host };
static void *uia_sub_vtbl[] = { uia_qi, obj_addref, uia_rel_maybe_raise, uia_opts, uia_pat, uia_prop_sub, uia_host };
struct uia_ctx { HRESULT (WINAPI *get)(void *, int, VARIANT *); void *hn; VARIANT out; };
static void uia_wrap(void *p) { struct uia_ctx *c = p; c->get(c->hn, 30018, &c->out); }
static void test_uia_unwind(void)
{
    typedef HRESULT (WINAPI *nfp_t)(void *, void **);
    typedef HRESULT (WINAPI *gpv_t)(void *, int, VARIANT *);
    typedef BOOL (WINAPI *nrel_t)(void *);
    nfp_t pFrom = (nfp_t)gp("uiautomationcore.dll", "UiaNodeFromProvider");
    gpv_t pGet = (gpv_t)gp("uiautomationcore.dll", "UiaGetPropertyValue");
    nrel_t pRel = (nrel_t)gp("uiautomationcore.dll", "UiaNodeRelease");
    CHECK(pFrom && pGet && pRel, "uia exports");
    if (!pFrom || !pGet || !pRel) return;
    Obj main_p = { uia_main_vtbl, 1 };
    g_uia_sub.vtbl = uia_sub_vtbl; g_uia_sub.ref = 1;
    g_uia_raise_rel = FALSE;
    void *hn = NULL;
    CHECK(pFrom(&main_p, &hn) == S_OK && hn, "UiaNodeFromProvider");
    if (!hn) return;
    struct uia_ctx c = { pGet, hn, { { { 0 } } } };
    struct seh_node sn = { 0, 0 };
    CHECK(seh_call(uia_wrap, &c, &sn) == 1 && sn.code == 0xE0D22011u, "UiaGetPropertyValue unwound");
    CHECK(g_uia_sub.ref == 1, "child_hn and res released on SEH unwind (sub ref %ld)", g_uia_sub.ref);
    pRel(hn);
    CHECK(main_p.ref == 1, "main provider released (ref %ld)", main_p.ref);
}

static const CLSID CLSID_DragDropHelper_ = { 0x4657278A, 0x411B, 0x11D2, { 0x83, 0x9A, 0x00, 0xC0, 0x4F, 0xD9, 0x18, 0xD0 } };
static const IID IID_IDragSourceHelper_ = { 0xDE5BF786, 0x477A, 0x11D2, { 0x83, 0x9D, 0x00, 0xC0, 0x4F, 0xD9, 0x18, 0xD0 } };
static BOOL g_do_raise_rel;
static ULONG WINAPI do_rel_maybe_raise(Obj *o)
{
    ULONG r = obj_release(o);
    if (g_do_raise_rel) { g_do_raise_rel = FALSE; RaiseException(0xE0D22012u, 0, 0, NULL); }
    return r;
}
static HRESULT WINAPI ds_qi(Obj *o, REFIID r, void **out)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IDropSource)) { *out = o; obj_addref(o); return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static HRESULT WINAPI ds_qcd(Obj *o, BOOL esc, DWORD ks) { (void)o; (void)esc; (void)ks; return DRAGDROP_S_CANCEL; }
static HRESULT WINAPI ds_gfb(Obj *o, DWORD eff) { (void)o; (void)eff; return DRAGDROP_S_USEDEFAULTCURSORS; }
static void *ds_vtbl[] = { ds_qi, obj_addref, obj_release, ds_qcd, ds_gfb };
static void *do_raise_vtbl[] = { do_qi, obj_addref, do_rel_maybe_raise, do_getdata, ret_notimpl2, do_querygetdata,
                                 ret_notimpl2, ret_notimpl3, ret_notimpl2, do_dadvise, ret_notimpl1, ret_notimpl1 };
struct ddd_ctx { IDataObject *d; IDropSource *s; };
static void ddd_wrap(void *p) { struct ddd_ctx *c = p; DWORD eff = 0; DoDragDrop(c->d, c->s, DROPEFFECT_COPY, &eff); }
static void test_drag_image_unwind(void)
{
    typedef LONG (WINAPI *inj_t)(int, HWND, int, int, const char *, DWORD, char *);
    inj_t pInj = (inj_t)gp("ole32.dll", "TitaniaInjectDrag");
    void *dsh = NULL;
    CHECK(CoCreateInstance(&CLSID_DragDropHelper_, NULL, CLSCTX_INPROC_SERVER, &IID_IDragSourceHelper_, &dsh) == S_OK && dsh, "DragDropHelper");
    if (!dsh) return;
    struct { SIZE sz; POINT off; HBITMAP bm; DWORD key; } shdi = { { 4, 4 }, { 0, 0 }, CreateBitmap(4, 4, 1, 32, NULL), 0 };
    Obj d = { do_raise_vtbl, 1 }, ds = { ds_vtbl, 1 };
    const WCHAR *one[] = { L"C:\\a" };
    g_hdrop = make_hdrop(one, 1, TRUE);
    HRESULT hr = ((HRESULT (WINAPI *)(void *, void *, IDataObject *))(*(void ***)dsh)[3])(dsh, &shdi, (IDataObject *)&d);
    CHECK(hr == S_OK, "InitializeFromBitmap 0x%08lx", hr);
    if (pInj) pInj(10, NULL, 0, 0, NULL, 1, NULL);   /* arm fake Wayland drag: must NOT be started before gone->Release() */
    g_do_raise_rel = TRUE;
    struct ddd_ctx c = { (IDataObject *)&d, (IDropSource *)&ds };
    struct seh_node sn = { 0, 0 };
    CHECK(seh_call(ddd_wrap, &c, &sn) == 1 && sn.code == 0xE0D22012u, "DoDragDrop unwound on drag-image Release");
    if (pInj) CHECK(pInj(14, NULL, 0, 0, NULL, 0, NULL) == 0, "Wayland drag was not started before gone->Release()");
    if (pInj) pInj(10, NULL, 0, 0, NULL, 0, NULL);
    GlobalFree(g_hdrop); g_hdrop = NULL;
    ((ULONG (WINAPI *)(void *))(*(void ***)dsh)[2])(dsh);
}

static void WINAPI sink_raise2(Obj *o, void *a, void *b) { (void)o; (void)a; (void)b; RaiseException(0xE0D22013u, 0, 0, NULL); }
static void WINAPI sink_raise0(Obj *o) { (void)o; RaiseException(0xE0D22014u, 0, 0, NULL); }
static void send_data_wrap(void *p) { IDataAdviseHolder_SendOnDataChange((IDataAdviseHolder *)p, NULL, 0, 0); }
static void send_save_wrap(void *p) { IOleAdviseHolder_SendOnSave((IOleAdviseHolder *)p); }
static void test_advise_send_unwind(void)
{
    void *vt[] = { sink_qi, obj_addref, obj_release, sink_raise2, sink_void2, sink_void1, sink_raise0, sink_void0 };
    Obj sink = { vt, 1 };
    IDataAdviseHolder *dah = NULL;
    if (CreateDataAdviseHolder(&dah) == S_OK && dah) {
        FORMATETC fe = { CF_TEXT, NULL, DVASPECT_CONTENT, -1, TYMED_HGLOBAL };
        DWORD conn = 0;
        IDataAdviseHolder_Advise(dah, NULL, &fe, 0, (IAdviseSink *)&sink, &conn);
        struct seh_node sn = { 0, 0 };
        CHECK(seh_call(send_data_wrap, dah, &sn) == 1 && sn.code == 0xE0D22013u, "SendOnDataChange unwound");
        IDataAdviseHolder_Unadvise(dah, conn);
        IDataAdviseHolder_Release(dah);
    }
    IOleAdviseHolder *oah = NULL;
    if (CreateOleAdviseHolder(&oah) == S_OK && oah) {
        DWORD conn = 0;
        IOleAdviseHolder_Advise(oah, (IAdviseSink *)&sink, &conn);
        struct seh_node sn = { 0, 0 };
        CHECK(seh_call(send_save_wrap, oah, &sn) == 1 && sn.code == 0xE0D22014u, "SendOnSave unwound");
        IOleAdviseHolder_Unadvise(oah, conn);
        IOleAdviseHolder_Release(oah);
    }
    CHECK(sink.ref == 1, "advise sink refs %ld", sink.ref);
}

/* ================================================================== 8. no artificial caps */
static const IID IID_ICryptographicBufferStatics_ = { 0x320b7e22, 0x3cb0, 0x4cdf, { 0x86, 0x63, 0x1d, 0x28, 0x91, 0x00, 0x65, 0xeb } };
#define BIG (64u * 1024u * 1024u + 1u)
static UINT32 ibuffer_len(void *b)
{
    UINT32 n = 0;
    ((HRESULT (WINAPI *)(void *, UINT32 *))(*(void ***)b)[7])(b, &n);
    return n;
}
static void test_crypto_buffer(void)
{
    typedef HRESULT (WINAPI *cs_t)(const WCHAR *, UINT32, void **);
    typedef HRESULT (WINAPI *ds_t)(void *);
    typedef HRESULT (WINAPI *gaf_t)(void *, REFIID, void **);
    cs_t pCs = (cs_t)gp("combase.dll", "WindowsCreateString");
    ds_t pDs = (ds_t)gp("combase.dll", "WindowsDeleteString");
    gaf_t pGaf = (gaf_t)gp("combase.dll", "RoGetActivationFactory");
    CHECK(pCs && pDs && pGaf, "combase exports");
    if (!pCs || !pDs || !pGaf) return;
    static const WCHAR cls[] = L"Windows.Security.Cryptography.CryptographicBuffer";
    void *hs = NULL, *f = NULL, *b = NULL;
    pCs(cls, (UINT32)wcslen(cls), &hs);
    HRESULT hr = pGaf(hs, &IID_ICryptographicBufferStatics_, &f);
    pDs(hs);
    CHECK(hr == S_OK && f, "CryptographicBuffer statics 0x%08lx", hr);
    if (!f) return;
    void **vt = *(void ***)f;
    hr = ((HRESULT (WINAPI *)(void *, UINT32, void **))vt[7])(f, BIG, &b);
    CHECK(hr == S_OK && b && ibuffer_len(b) == BIG, "GenerateRandom(64 MiB + 1): 0x%08lx", hr);
    if (b) ((ULONG (WINAPI *)(void *))(*(void ***)b)[2])(b);
    BYTE *data = VirtualAlloc(NULL, BIG, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    b = NULL;
    hr = data ? ((HRESULT (WINAPI *)(void *, UINT32, const BYTE *, void **))vt[9])(f, BIG, data, &b) : E_OUTOFMEMORY;
    CHECK(hr == S_OK && b && ibuffer_len(b) == BIG, "CreateFromByteArray(64 MiB + 1): 0x%08lx", hr);
    if (b) ((ULONG (WINAPI *)(void *))(*(void ***)b)[2])(b);
    if (data) VirtualFree(data, 0, MEM_RELEASE);
    ((ULONG (WINAPI *)(void *))vt[2])(f);
}

static void test_picture_save(void)
{
    BITMAPINFO bi = { { sizeof(BITMAPINFOHEADER), 4800, 4800, 1, 24, BI_RGB, 0, 0, 0, 0, 0 } };
    void *bits = NULL;
    HBITMAP bm = CreateDIBSection(NULL, &bi, DIB_RGB_COLORS, &bits, NULL, 0);   /* 69 MB of pixels */
    CHECK(bm != NULL, "CreateDIBSection 4800x4800");
    if (!bm) return;
    PICTDESC pd = { sizeof pd, PICTYPE_BITMAP };
    pd.bmp.hbitmap = bm;
    IPicture *pic = NULL;
    HRESULT hr = OleCreatePictureIndirect(&pd, &IID_IPicture, TRUE, (void **)&pic);
    CHECK(hr == S_OK && pic, "OleCreatePictureIndirect 0x%08lx", hr);
    if (!pic) { DeleteObject(bm); return; }
    IPersistStream *ps = NULL;
    IStream *mem = NULL;
    CreateStreamOnHGlobal(NULL, TRUE, &mem);
    if (IPicture_QueryInterface(pic, &IID_IPersistStream, (void **)&ps) == S_OK && ps && mem) {
        hr = IPersistStream_Save(ps, mem, TRUE);
        ULARGE_INTEGER end = { { 0 } };
        LARGE_INTEGER zero = { { 0 } };
        IStream_Seek(mem, zero, STREAM_SEEK_CUR, &end);
        CHECK(hr == S_OK && end.QuadPart > 64ull * 1024 * 1024 + 8, "IPicture Save > 64 MiB: 0x%08lx %llu", hr, (unsigned long long)end.QuadPart);
        IPersistStream_Release(ps);
    } else CHECK(0, "IPicture IPersistStream");
    if (mem) IStream_Release(mem);
    IPicture_Release(pic);
}

static void test_imagelist(void)
{
    HIMAGELIST il = ImageList_Create(16, 16, ILC_COLOR32, 0, 64);
    CHECK(il != NULL, "ImageList_Create");
    if (!il) return;
    for (int s = 0; s < 3; s++) {   /* 3 x 683 = 2049 images: 32784 px in one column, 32784 px in one row */
        BITMAPINFO bi = { { sizeof(BITMAPINFOHEADER), 683 * 16, -16, 1, 32, BI_RGB, 0, 0, 0, 0, 0 } };
        DWORD *px = NULL;
        HBITMAP bm = CreateDIBSection(NULL, &bi, DIB_RGB_COLORS, (void **)&px, NULL, 0);
        if (!bm) break;
        for (int i = 0; i < 683 * 16 * 16; i++) px[i] = 0xFF000000u | (DWORD)(s + 1);
        ImageList_Add(il, bm, NULL);
        DeleteObject(bm);
    }
    CHECK(ImageList_GetImageCount(il) == 2049, "count %d", ImageList_GetImageCount(il));
    IMAGEINFO ii = { 0 };
    BITMAP b = { 0 };
    CHECK(ImageList_GetImageInfo(il, 2048, &ii) && ii.rcImage.top == 2048 * 16 && ii.rcImage.left == 0 &&
          GetObjectW(ii.hbmImage, sizeof b, &b) && b.bmHeight >= 2049 * 16, "atlas past 32768 px: top %ld height %ld",
          ii.rcImage.top, b.bmHeight);
    IStream *st = NULL;
    CreateStreamOnHGlobal(NULL, TRUE, &st);
    CHECK(st && ImageList_Write(il, st), "ImageList_Write");
    if (st) {
        LARGE_INTEGER zero = { { 0 } };
        IStream_Seek(st, zero, STREAM_SEEK_SET, NULL);
        HIMAGELIST il2 = ImageList_Read(st);
        CHECK(il2 && ImageList_GetImageCount(il2) == 2049, "ImageList_Read of 2049 images: %p", (void *)il2);
        if (il2) ImageList_Destroy(il2);
        IStream_Release(st);
    }
    ImageList_Destroy(il);
}

/* an IEnumVARIANT of another process through the ORPC proxy: Next of > 256 MiB ([out, size_is(celt)]) */
static HRESULT WINAPI ev_qi(Obj *o, REFIID r, void **out)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IEnumVARIANT)) { *out = o; obj_addref(o); return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static HRESULT WINAPI ev_next(Obj *o, ULONG celt, VARIANT *rg, ULONG *got)
{
    (void)o;
    if (celt) { rg[0].vt = VT_I4; rg[0].lVal = 0x1440; }
    if (got) *got = celt ? 1 : 0;
    return S_OK;
}
static HRESULT WINAPI ev_skip(Obj *o, ULONG n) { (void)o; (void)n; return E_NOTIMPL; }
static HRESULT WINAPI ev_reset(Obj *o) { (void)o; return E_NOTIMPL; }
static void *ev_vtbl[] = { ev_qi, obj_addref, obj_release, ev_next, ev_skip, ev_reset, ret_notimpl1 };
static int orpc_host(const char *dir)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    static Obj ev = { ev_vtbl, 1 };
    char f[MAX_PATH];
    IStream *st = NULL;
    HGLOBAL hg = NULL;
    DWORD n = 0;
    BOOL ok = SUCCEEDED(CreateStreamOnHGlobal(NULL, TRUE, &st)) &&
              SUCCEEDED(CoMarshalInterface(st, &IID_IEnumVARIANT, (IUnknown *)&ev, MSHCTX_LOCAL, NULL, MSHLFLAGS_TABLESTRONG)) &&
              SUCCEEDED(GetHGlobalFromStream(st, &hg));
    if (ok) {
        STATSTG ss;
        IStream_Stat(st, &ss, STATFLAG_NONAME);
        snprintf(f, sizeof f, "%s\\ref.bin", dir);
        HANDLE h = CreateFileA(f, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        WriteFile(h, GlobalLock(hg), (DWORD)ss.cbSize.QuadPart, &n, NULL);
        GlobalUnlock(hg);
        CloseHandle(h);
        snprintf(f, sizeof f, "%s\\ready", dir);
        CloseHandle(CreateFileA(f, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL));
    }
    snprintf(f, sizeof f, "%s\\done", dir);
    for (int i = 0; i < 600 && GetFileAttributesA(f) == INVALID_FILE_ATTRIBUTES; i++) Sleep(20);
    return ok ? 0 : 1;
}
static void test_orpc_big_out(void)
{
    char exe[MAX_PATH], dir[MAX_PATH], f[MAX_PATH], cmd[3 * MAX_PATH];
    GetModuleFileNameA(NULL, exe, MAX_PATH);
    GetTempPathA(MAX_PATH, dir);
    snprintf(dir + strlen(dir), MAX_PATH - strlen(dir), "h22s4_orpc_%lu", GetCurrentProcessId());
    CreateDirectoryA(dir, NULL);
    snprintf(cmd, sizeof cmd, "\"%s\" host \"%s\"", exe, dir);
    STARTUPINFOA si = { sizeof si };
    PROCESS_INFORMATION pi = { 0 };
    CHECK(CreateProcessA(exe, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi), "start the host");
    if (!pi.hProcess) return;
    snprintf(f, sizeof f, "%s\\ready", dir);
    for (int i = 0; i < 500 && GetFileAttributesA(f) == INVALID_FILE_ATTRIBUTES; i++) Sleep(10);
    snprintf(f, sizeof f, "%s\\ref.bin", dir);
    HANDLE h = CreateFileA(f, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    BYTE ref[4096];
    DWORD n = 0;
    if (h != INVALID_HANDLE_VALUE) { ReadFile(h, ref, sizeof ref, &n, NULL); CloseHandle(h); }
    CHECK(n > 0, "the host's object reference");
    IStream *st = NULL;
    IEnumVARIANT *proxy = NULL;
    if (n && SUCCEEDED(CreateStreamOnHGlobal(NULL, TRUE, &st))) {
        LARGE_INTEGER zero = { { 0 } };
        IStream_Write(st, ref, n, NULL);
        IStream_Seek(st, zero, STREAM_SEEK_SET, NULL);
        HRESULT hr = CoUnmarshalInterface(st, &IID_IEnumVARIANT, (void **)&proxy);
        CHECK(hr == S_OK && proxy, "CoUnmarshalInterface 0x%08lx", hr);
        IStream_Release(st);
    }
    if (proxy) {
        ULONG want = (256u << 20) / (ULONG)sizeof(VARIANT) + 1u, got = 0;
        VARIANT *buf = VirtualAlloc(NULL, (SIZE_T)want * sizeof(VARIANT), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        HRESULT hr = buf ? IEnumVARIANT_Next(proxy, want, buf, &got) : E_OUTOFMEMORY;
        CHECK(hr == S_OK && got == 1 && buf[0].vt == VT_I4 && buf[0].lVal == 0x1440,
              "Next of > 256 MiB (%lu VARIANTs) through the proxy: 0x%08lx got %lu", want, hr, got);
        if (buf) VirtualFree(buf, 0, MEM_RELEASE);
        IEnumVARIANT_Release(proxy);
    }
    snprintf(f, sizeof f, "%s\\done", dir);
    CloseHandle(CreateFileA(f, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL));
    CHECK(WaitForSingleObject(pi.hProcess, 10000) == WAIT_OBJECT_0, "the host ends");
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    DeleteFileA(f);
    snprintf(f, sizeof f, "%s\\ready", dir); DeleteFileA(f);
    snprintf(f, sizeof f, "%s\\ref.bin", dir); DeleteFileA(f);
    RemoveDirectoryA(dir);
}

int main(int argc, char **argv)
{
    if (argc == 3 && !strcmp(argv[1], "host")) return orpc_host(argv[2]);
    const char *sel = argc > 1 ? argv[1] : NULL;
    int all = !sel || !strcmp(sel, "all");
    int core = all || !strcmp(sel, "core");
    int s8 = all || !strcmp(sel, "8");
    int ran = 0;
    g_noaccess = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
    OleInitialize(NULL);
    if (core || !strcmp(sel, "1")) { ran = 1; test_hdrop(); }
    if (core || !strcmp(sel, "2")) { ran = 1; test_winrt_propvalue(); }
    if (core || !strcmp(sel, "3")) { ran = 1; test_rot(); }
    if (core || !strcmp(sel, "4")) { ran = 1; test_urlmon(); }
    if (core || !strcmp(sel, "5")) { ran = 1; test_indirect_string(); }
    if (core || !strcmp(sel, "6")) { ran = 1; test_url_escape(); }
    if (core || !strcmp(sel, "7")) { ran = 1; test_advise_enum(); test_raising_save(); test_uia_unwind(); test_drag_image_unwind(); test_advise_send_unwind(); }
    if (s8 || !strcmp(sel, "8a")) { ran = 1; test_crypto_buffer(); }
    if (s8 || !strcmp(sel, "8b")) { ran = 1; test_picture_save(); }
    if (s8 || !strcmp(sel, "8c")) { ran = 1; test_imagelist(); }
    if (s8 || !strcmp(sel, "8d")) { ran = 1; test_orpc_big_out(); }
    CHECK(ran, "unknown section '%s'", sel ? sel : "");
    OleUninitialize();
    if (g_fails) {
        printf("TEST_H22_S4_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H22_S4_1440 OK\n");
    return 0;
}
