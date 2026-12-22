/*
 * Regression tests for Phase 2 Wave 2M (i386 misc conformance burn-down):
 *  1. oleaut32!DispCallFunc: i386 CC_STDCALL callee stack-pop check -> DISP_E_BADCALLEE.
 *  2. scrrun Scripting.Dictionary::get_HashVal: NaN (VT_R4/VT_R8/VT_DATE) -> CTL_E_ILLEGALFUNCTIONCALL + -1; Inf -> 0.
 *  3. vbscript: 1/0 & CInt(1)/Empty raise Err 11 (div-by-zero) on both i386 & x64; 0/0 raises Err 6 (overflow).
 *  4. riched32 EM_GETLINE buffer_len=1 copies 1 char + riched20 detached ITextRange/ITextSelection::GetText(NULL) -> CO_E_RELEASED.
 *  5. dmloader IDirectMusicLoader8::GetObject rejects invalid segment bytes (DMUS_E_UNSUPPORTED_STREAM) & accepts RIFF WAVE.
 *  6. dwrite IDWriteTextLayout NFC-composes 'e'+U+0300 -> 2 glyphs for {'a','e',0x0300} even without libharfbuzz.
 *  7. usp10 ScriptShapeOpenType Arabic visual-LTR (!fRTL) matches reversed RTL glyph/cluster shaping.
 *  8. registry: HKLM\...\AeDebug exists on both native & WoW64 views (RegOpenKeyExA succeeds).
 *  9. debugapi/file_map: SEC_IMAGE MapViewOfFile/UnmapViewOfFile emits LOAD_DLL/UNLOAD_DLL_DEBUG_EVENT (filtering 64-bit on i386).
 * 10. dbghelp: EnumerateLoadedModulesW64 on i386 WoW64 child reports system DLLs under system32\.
 */
#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <ole2.h>
#include <oaidl.h>
#include <oleauto.h>
#include <richedit.h>
#include <richole.h>
#include <usp10.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

/* ---- 1. oleaut32!DispCallFunc stdcall arity check ---- */
static UINT WINAPI stdcall_1arg(UINT a) { return a + 41; }
static UINT CDECL cdecl_1arg(UINT a) { return a + 99; }

static void test_dispcall_stdcall_arity(void)
{
    VARIANT args[2], *pargs[2], res;
    VARTYPE types[2] = { VT_UI4, VT_UI4 };
    HRESULT hr;
    VariantInit(&args[0]); VariantInit(&args[1]); VariantInit(&res);
    V_VT(&args[0]) = VT_UI4; V_UI4(&args[0]) = 1;
    V_VT(&args[1]) = VT_UI4; V_UI4(&args[1]) = 2;
    pargs[0] = &args[0]; pargs[1] = &args[1];

    hr = DispCallFunc(NULL, (ULONG_PTR)stdcall_1arg, CC_STDCALL, VT_UI4, 1, types, pargs, &res);
    CHECK(hr == S_OK && V_VT(&res) == VT_UI4 && V_UI4(&res) == 42,
          "DispCallFunc(1 arg) hr=0x%08lx vt=%u val=%lu", (unsigned long)hr, V_VT(&res), (unsigned long)V_UI4(&res));

#if !defined(_WIN64)
    hr = DispCallFunc(NULL, (ULONG_PTR)stdcall_1arg, CC_STDCALL, VT_UI4, 0, types, pargs, &res);
    CHECK(hr == DISP_E_BADCALLEE, "DispCallFunc(0 args on 1-arg stdcall) hr=0x%08lx expected DISP_E_BADCALLEE", (unsigned long)hr);

    hr = DispCallFunc(NULL, (ULONG_PTR)stdcall_1arg, CC_STDCALL, VT_UI4, 2, types, pargs, &res);
    CHECK(hr == DISP_E_BADCALLEE, "DispCallFunc(2 args on 1-arg stdcall) hr=0x%08lx expected DISP_E_BADCALLEE", (unsigned long)hr);

    hr = DispCallFunc(NULL, (ULONG_PTR)cdecl_1arg, CC_CDECL, VT_UI4, 1, types, pargs, &res);
    CHECK(hr == S_OK && V_UI4(&res) == 100, "DispCallFunc(cdecl) hr=0x%08lx val=%lu", (unsigned long)hr, (unsigned long)V_UI4(&res));
#else
    (void)cdecl_1arg;
#endif
}

/* ---- 2. scrrun Scripting.Dictionary get_HashVal NaN vs Inf ---- */
static const GUID MY_CLSID_Dictionary = { 0xee09b103, 0x97e0, 0x11cf, { 0x97, 0x8f, 0x00, 0xa0, 0x24, 0x63, 0xe0, 0x6f } };
static const GUID MY_IID_IDictionary  = { 0x42c642c1, 0x97e1, 0x11cf, { 0x97, 0x8f, 0x00, 0xa0, 0x24, 0x63, 0xe0, 0x6f } };

typedef struct MyIDictionary MyIDictionary;
typedef struct MyIDictionaryVtbl {
    HRESULT (WINAPI *QueryInterface)(MyIDictionary *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(MyIDictionary *);
    ULONG   (WINAPI *Release)(MyIDictionary *);
    HRESULT (WINAPI *GetTypeInfoCount)(MyIDictionary *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(MyIDictionary *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(MyIDictionary *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(MyIDictionary *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *putref_Item)(MyIDictionary *, VARIANT *, VARIANT *);
    HRESULT (WINAPI *put_Item)(MyIDictionary *, VARIANT *, VARIANT *);
    HRESULT (WINAPI *get_Item)(MyIDictionary *, VARIANT *, VARIANT *);
    HRESULT (WINAPI *Add)(MyIDictionary *, VARIANT *, VARIANT *);
    HRESULT (WINAPI *get_Count)(MyIDictionary *, LONG *);
    HRESULT (WINAPI *Exists)(MyIDictionary *, VARIANT *, VARIANT_BOOL *);
    HRESULT (WINAPI *Items)(MyIDictionary *, VARIANT *);
    HRESULT (WINAPI *put_Key)(MyIDictionary *, VARIANT *, VARIANT *);
    HRESULT (WINAPI *Keys)(MyIDictionary *, VARIANT *);
    HRESULT (WINAPI *Remove)(MyIDictionary *, VARIANT *);
    HRESULT (WINAPI *RemoveAll)(MyIDictionary *);
    HRESULT (WINAPI *put_CompareMode)(MyIDictionary *, LONG);
    HRESULT (WINAPI *get_CompareMode)(MyIDictionary *, LONG *);
    HRESULT (WINAPI *_NewEnum)(MyIDictionary *, IUnknown **);
    HRESULT (WINAPI *get_HashVal)(MyIDictionary *, VARIANT *, VARIANT *);
} MyIDictionaryVtbl;
struct MyIDictionary { const MyIDictionaryVtbl *lpVtbl; };

static void test_scrrun_hashval_nan(void)
{
    MyIDictionary *dict = NULL;
    HRESULT hr = CoCreateInstance(&MY_CLSID_Dictionary, NULL, CLSCTX_INPROC_SERVER, &MY_IID_IDictionary, (void **)&dict);
    CHECK(hr == S_OK && dict != NULL, "CoCreateInstance(Dictionary) hr=0x%08lx", (unsigned long)hr);
    if (!dict) return;

    union { float f; DWORD u; } fnan, finf;
    union { double d; ULONGLONG u; } dnan, dinf;
    fnan.u = 0x7fa00000u; /* matches 10.0f with exp_bias=0xff -> 0x233 on x64 */
    finf.u = 0x7f800000u;
    dnan.u = 0x7ff4000000000000ULL;
    dinf.u = 0x7ff0000000000000ULL;

    VARIANT k, h;
    VariantInit(&k); VariantInit(&h);
    V_VT(&k) = VT_R4; V_R4(&k) = fnan.f;
    hr = dict->lpVtbl->get_HashVal(dict, &k, &h);
#if !defined(_WIN64)
    CHECK(hr == (HRESULT)0x800A0005u && V_VT(&h) == VT_I4 && V_I4(&h) == -1,
          "HashVal(VT_R4 NaN) hr=0x%08lx vt=%u val=%ld", (unsigned long)hr, V_VT(&h), (long)V_I4(&h));
#else
    CHECK(hr == S_OK && V_VT(&h) == VT_I4 && V_I4(&h) == 0x233,
          "HashVal(x64 VT_R4 NaN) hr=0x%08lx vt=%u val=0x%lx", (unsigned long)hr, V_VT(&h), (unsigned long)V_I4(&h));
#endif

    VariantInit(&h);
    V_VT(&k) = VT_R8; V_R8(&k) = dnan.d;
    hr = dict->lpVtbl->get_HashVal(dict, &k, &h);
#if !defined(_WIN64)
    CHECK(hr == (HRESULT)0x800A0005u && V_VT(&h) == VT_I4 && V_I4(&h) == -1,
          "HashVal(VT_R8 NaN) hr=0x%08lx vt=%u val=%ld", (unsigned long)hr, V_VT(&h), (long)V_I4(&h));
#else
    CHECK(hr == S_OK && V_VT(&h) == VT_I4 && V_I4(&h) == 0x233,
          "HashVal(x64 VT_R8 NaN) hr=0x%08lx vt=%u val=0x%lx", (unsigned long)hr, V_VT(&h), (unsigned long)V_I4(&h));
#endif

    VariantInit(&h);
    V_VT(&k) = VT_DATE; V_DATE(&k) = dnan.d;
    hr = dict->lpVtbl->get_HashVal(dict, &k, &h);
#if !defined(_WIN64)
    CHECK(hr == (HRESULT)0x800A0005u && V_VT(&h) == VT_I4 && V_I4(&h) == -1,
          "HashVal(VT_DATE NaN) hr=0x%08lx vt=%u val=%ld", (unsigned long)hr, V_VT(&h), (long)V_I4(&h));
#else
    CHECK(hr == S_OK && V_VT(&h) == VT_I4 && V_I4(&h) == 0x233,
          "HashVal(x64 VT_DATE NaN) hr=0x%08lx vt=%u val=0x%lx", (unsigned long)hr, V_VT(&h), (unsigned long)V_I4(&h));
#endif

    VariantInit(&h);
    V_VT(&k) = VT_R4; V_R4(&k) = finf.f;
    hr = dict->lpVtbl->get_HashVal(dict, &k, &h);
    CHECK(hr == S_OK && V_VT(&h) == VT_I4 && V_I4(&h) == 0,
          "HashVal(VT_R4 Inf) hr=0x%08lx vt=%u val=%ld", (unsigned long)hr, V_VT(&h), (long)V_I4(&h));

    VariantInit(&h);
    V_VT(&k) = VT_R8; V_R8(&k) = dinf.d;
    hr = dict->lpVtbl->get_HashVal(dict, &k, &h);
    CHECK(hr == S_OK && V_VT(&h) == VT_I4 && V_I4(&h) == 0,
          "HashVal(VT_R8 Inf) hr=0x%08lx vt=%u val=%ld", (unsigned long)hr, V_VT(&h), (long)V_I4(&h));

    dict->lpVtbl->Release(dict);
}

/* ---- 3. vbscript division by zero -> Err 11 (0/0 -> Err 6) ---- */
static const GUID MY_CLSID_VBScript = { 0xb54f3741, 0x5b07, 0x11cf, { 0xa4, 0xb0, 0x00, 0xaa, 0x00, 0x4a, 0x55, 0xe8 } };
static const GUID MY_IID_IActiveScript = { 0xbb1a2ae1, 0xa4f9, 0x11cf, { 0x8f, 0x20, 0x00, 0x80, 0x5f, 0x2c, 0xd0, 0x64 } };
static const GUID MY_IID_IActiveScriptSite = { 0xdb01a1e3, 0xa42b, 0x11cf, { 0x8f, 0x20, 0x00, 0x80, 0x5f, 0x2c, 0xd0, 0x64 } };
#ifdef _WIN64
static const GUID MY_IID_IActiveScriptParse = { 0xc7ef7658, 0xe1ee, 0x480e, { 0x97, 0xea, 0xd5, 0x2c, 0xb4, 0xd7, 0x6d, 0x17 } };
#else
static const GUID MY_IID_IActiveScriptParse = { 0xbb1a2ae2, 0xa4f9, 0x11cf, { 0x8f, 0x20, 0x00, 0x80, 0x5f, 0x2c, 0xd0, 0x64 } };
#endif

typedef struct MyAS MyAS;
typedef struct MyASVtbl {
    HRESULT (WINAPI *QueryInterface)(MyAS *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(MyAS *);
    ULONG   (WINAPI *Release)(MyAS *);
    HRESULT (WINAPI *SetScriptSite)(MyAS *, void *);
    HRESULT (WINAPI *GetScriptSite)(MyAS *, REFIID, void **);
    HRESULT (WINAPI *SetScriptState)(MyAS *, DWORD);
    HRESULT (WINAPI *GetScriptState)(MyAS *, DWORD *);
    HRESULT (WINAPI *Close)(MyAS *);
    HRESULT (WINAPI *AddNamedItem)(MyAS *, LPCOLESTR, DWORD);
    HRESULT (WINAPI *AddTypeLib)(MyAS *, REFGUID, DWORD, DWORD, DWORD);
    HRESULT (WINAPI *GetScriptDispatch)(MyAS *, LPCOLESTR, IDispatch **);
    HRESULT (WINAPI *GetCurrentScriptThreadID)(MyAS *, DWORD *);
    HRESULT (WINAPI *GetScriptThreadID)(MyAS *, DWORD, DWORD *);
    HRESULT (WINAPI *GetScriptThreadState)(MyAS *, DWORD, DWORD *);
    HRESULT (WINAPI *InterruptScriptThread)(MyAS *, DWORD, const EXCEPINFO *, DWORD);
    HRESULT (WINAPI *Clone)(MyAS *, MyAS **);
} MyASVtbl;
struct MyAS { const MyASVtbl *lpVtbl; };

typedef struct MyASP MyASP;
typedef struct MyASPVtbl {
    HRESULT (WINAPI *QueryInterface)(MyASP *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(MyASP *);
    ULONG   (WINAPI *Release)(MyASP *);
    HRESULT (WINAPI *InitNew)(MyASP *);
    HRESULT (WINAPI *AddScriptlet)(MyASP *, LPCOLESTR, LPCOLESTR, LPCOLESTR, LPCOLESTR, LPCOLESTR, LPCOLESTR, DWORD_PTR, ULONG, DWORD, BSTR *, EXCEPINFO *);
    HRESULT (WINAPI *ParseScriptText)(MyASP *, LPCOLESTR, LPCOLESTR, IUnknown *, LPCOLESTR, DWORD_PTR, ULONG, DWORD, VARIANT *, EXCEPINFO *);
} MyASPVtbl;
struct MyASP { const MyASPVtbl *lpVtbl; };

typedef struct MySite MySite;
typedef struct MySiteVtbl {
    HRESULT (WINAPI *QueryInterface)(MySite *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(MySite *);
    ULONG   (WINAPI *Release)(MySite *);
    HRESULT (WINAPI *GetLCID)(MySite *, LCID *);
    HRESULT (WINAPI *GetItemInfo)(MySite *, LPCOLESTR, DWORD, IUnknown **, ITypeInfo **);
    HRESULT (WINAPI *GetDocVersionString)(MySite *, BSTR *);
    HRESULT (WINAPI *OnScriptTerminate)(MySite *, const VARIANT *, const EXCEPINFO *);
    HRESULT (WINAPI *OnStateChange)(MySite *, DWORD);
    HRESULT (WINAPI *OnScriptError)(MySite *, void *);
    HRESULT (WINAPI *OnEnterScript)(MySite *);
    HRESULT (WINAPI *OnLeaveScript)(MySite *);
} MySiteVtbl;
struct MySite { const MySiteVtbl *lpVtbl; };

static HRESULT WINAPI site_qi(MySite *s, REFIID r, void **p) {
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &MY_IID_IActiveScriptSite)) { *p = s; return S_OK; }
    *p = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI site_ar(MySite *s) { (void)s; return 2; }
static ULONG WINAPI site_rl(MySite *s) { (void)s; return 1; }
static HRESULT WINAPI site_lcid(MySite *s, LCID *l) { (void)s; *l = 0x409; return S_OK; }
static HRESULT WINAPI site_item(MySite *s, LPCOLESTR n, DWORD m, IUnknown **u, ITypeInfo **t) { (void)s; (void)n; (void)m; (void)u; (void)t; return TYPE_E_ELEMENTNOTFOUND; }
static HRESULT WINAPI site_ver(MySite *s, BSTR *b) { (void)s; (void)b; return E_NOTIMPL; }
static HRESULT WINAPI site_term(MySite *s, const VARIANT *v, const EXCEPINFO *e) { (void)s; (void)v; (void)e; return S_OK; }
static HRESULT WINAPI site_state(MySite *s, DWORD st) { (void)s; (void)st; return S_OK; }
static HRESULT WINAPI site_err(MySite *s, void *e) { (void)s; (void)e; return S_OK; }
static HRESULT WINAPI site_ok(MySite *s) { (void)s; return S_OK; }

static const MySiteVtbl g_site_vtbl = {
    site_qi, site_ar, site_rl, site_lcid, site_item, site_ver, site_term, site_state, site_err, site_ok, site_ok
};

static LONG eval_vbs_long(MyASP *asp, const WCHAR *expr)
{
    VARIANT r; EXCEPINFO ei;
    VariantInit(&r); memset(&ei, 0, sizeof(ei));
    HRESULT hr = asp->lpVtbl->ParseScriptText(asp, expr, NULL, NULL, NULL, 0, 0, 0x20 /* SCRIPTTEXT_ISEXPRESSION */, &r, &ei);
    CHECK(hr == S_OK, "VBScript expr failed hr=0x%08lx", (unsigned long)hr);
    LONG out = (V_VT(&r) == VT_I4) ? V_I4(&r) : (V_VT(&r) == VT_I2) ? V_I2(&r) : -999;
    VariantClear(&r);
    return out;
}

static void test_vbscript_divzero(void)
{
    MyAS *as = NULL; MyASP *asp = NULL;
    MySite site = { &g_site_vtbl };
    HRESULT hr = CoCreateInstance(&MY_CLSID_VBScript, NULL, CLSCTX_INPROC_SERVER, &MY_IID_IActiveScript, (void **)&as);
    CHECK(hr == S_OK && as != NULL, "CoCreateInstance(VBScript) hr=0x%08lx", (unsigned long)hr);
    if (!as) return;
    hr = as->lpVtbl->QueryInterface(as, &MY_IID_IActiveScriptParse, (void **)&asp);
    CHECK(hr == S_OK && asp != NULL, "QI(IActiveScriptParse) hr=0x%08lx", (unsigned long)hr);
    if (asp) {
        as->lpVtbl->SetScriptSite(as, &site);
        asp->lpVtbl->InitNew(asp);
        as->lpVtbl->SetScriptState(as, 2 /* SCRIPTSTATE_CONNECTED */);
        EXCEPINFO ei; memset(&ei, 0, sizeof(ei));
        const WCHAR *code =
            L"Dim e1, e2, e3\r\n"
            L"On Error Resume Next\r\n"
            L"Err.Clear : x = 1 / 0 : e1 = Err.Number\r\n"
            L"Err.Clear : x = CInt(1) / Empty : e2 = Err.Number\r\n"
            L"Err.Clear : x = 0 / 0 : e3 = Err.Number\r\n";
        hr = asp->lpVtbl->ParseScriptText(asp, code, NULL, NULL, NULL, 0, 0, 0, NULL, &ei);
        CHECK(hr == S_OK, "VBScript ParseScriptText hr=0x%08lx", (unsigned long)hr);
        LONG e1 = eval_vbs_long(asp, L"e1");
        LONG e2 = eval_vbs_long(asp, L"e2");
        LONG e3 = eval_vbs_long(asp, L"e3");
        CHECK(e1 == 11, "VBScript 1/0 Err.Number=%ld expected 11", (long)e1);
        CHECK(e2 == 11, "VBScript CInt(1)/Empty Err.Number=%ld expected 11", (long)e2);
        CHECK(e3 == 6,  "VBScript 0/0 Err.Number=%ld expected 6", (long)e3);
        asp->lpVtbl->Release(asp);
    }
    as->lpVtbl->Close(as);
    as->lpVtbl->Release(as);
}

/* ---- 4. riched32 EM_GETLINE(cap=1) & riched20 detached GetText ---- */
static const GUID MY_IID_ITextDocument = { 0x8cc497c0, 0xa1df, 0x11ce, { 0x80, 0x98, 0x00, 0xaa, 0x00, 0x47, 0xbe, 0x5d } };

typedef struct MyITextRange MyITextRange;
typedef struct MyITextRangeVtbl {
    HRESULT (WINAPI *QueryInterface)(MyITextRange *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(MyITextRange *);
    ULONG   (WINAPI *Release)(MyITextRange *);
    HRESULT (WINAPI *GetTypeInfoCount)(MyITextRange *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(MyITextRange *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(MyITextRange *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(MyITextRange *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *GetText)(MyITextRange *, BSTR *);
} MyITextRangeVtbl;
struct MyITextRange { const MyITextRangeVtbl *lpVtbl; };

typedef struct MyITextDoc MyITextDoc;
typedef struct MyITextDocVtbl {
    HRESULT (WINAPI *QueryInterface)(MyITextDoc *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(MyITextDoc *);
    ULONG   (WINAPI *Release)(MyITextDoc *);
    HRESULT (WINAPI *GetTypeInfoCount)(MyITextDoc *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(MyITextDoc *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(MyITextDoc *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(MyITextDoc *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *GetName)(MyITextDoc *, BSTR *);
    HRESULT (WINAPI *GetSelection)(MyITextDoc *, MyITextRange **);
    HRESULT (WINAPI *GetStoryCount)(MyITextDoc *, LONG *);
    HRESULT (WINAPI *GetStoryRanges)(MyITextDoc *, void **);
    HRESULT (WINAPI *GetSaved)(MyITextDoc *, LONG *);
    HRESULT (WINAPI *SetSaved)(MyITextDoc *, LONG);
    HRESULT (WINAPI *GetDefaultTabStop)(MyITextDoc *, float *);
    HRESULT (WINAPI *SetDefaultTabStop)(MyITextDoc *, float);
    HRESULT (WINAPI *New)(MyITextDoc *);
    HRESULT (WINAPI *Open)(MyITextDoc *, VARIANT *, LONG, LONG);
    HRESULT (WINAPI *Save)(MyITextDoc *, VARIANT *, LONG, LONG);
    HRESULT (WINAPI *Freeze)(MyITextDoc *, LONG *);
    HRESULT (WINAPI *Unfreeze)(MyITextDoc *, LONG *);
    HRESULT (WINAPI *BeginEditCollection)(MyITextDoc *);
    HRESULT (WINAPI *EndEditCollection)(MyITextDoc *);
    HRESULT (WINAPI *Undo)(MyITextDoc *, LONG, LONG *);
    HRESULT (WINAPI *Redo)(MyITextDoc *, LONG, LONG *);
    HRESULT (WINAPI *Range)(MyITextDoc *, LONG, LONG, MyITextRange **);
} MyITextDocVtbl;
struct MyITextDoc { const MyITextDocVtbl *lpVtbl; };

static void test_richedit_fixes(void)
{
    HMODULE h32 = LoadLibraryA("riched32.dll");
    CHECK(h32 != NULL, "LoadLibrary(riched32)");
    if (h32) {
        HWND w = CreateWindowExA(0, "RichEdit", "", ES_MULTILINE | WS_POPUP, 0, 0, 200, 100, NULL, NULL, NULL, NULL);
        CHECK(w != NULL, "CreateWindow(RichEdit)");
        if (w) {
            SendMessageA(w, WM_SETTEXT, 0, (LPARAM)"foo bar\r\n");
            char buf[16];
            memset(buf, 0xBB, sizeof(buf));
            *(WORD *)buf = 1;
            LRESULT n = SendMessageA(w, EM_GETLINE, 0, (LPARAM)buf);
#if !defined(_WIN64)
            CHECK(n == 1 && buf[0] == 'f' && buf[1] == 0 && (unsigned char)buf[2] == 0xBB,
                  "riched32 i386 EM_GETLINE(cap=1) n=%ld b0=0x%02x b1=0x%02x b2=0x%02x",
                  (long)n, (unsigned char)buf[0], (unsigned char)buf[1], (unsigned char)buf[2]);
#else
            CHECK(n == 0 && buf[0] == 0 && buf[1] == 0 && (unsigned char)buf[2] == 0xBB,
                  "riched32 x64 EM_GETLINE(cap=1) n=%ld b0=0x%02x b1=0x%02x b2=0x%02x",
                  (long)n, (unsigned char)buf[0], (unsigned char)buf[1], (unsigned char)buf[2]);
#endif
            DestroyWindow(w);
        }
    }
    HMODULE h20 = LoadLibraryA("riched20.dll");
    CHECK(h20 != NULL, "LoadLibrary(riched20)");
    if (h20) {
        HWND w = CreateWindowExA(0, "RichEdit20A", "", ES_MULTILINE | WS_POPUP, 0, 0, 200, 100, NULL, NULL, NULL, NULL);
        CHECK(w != NULL, "CreateWindow(RichEdit20A)");
        if (w) {
            IRichEditOle *ole = NULL;
            SendMessageA(w, EM_GETOLEINTERFACE, 0, (LPARAM)&ole);
            CHECK(ole != NULL, "EM_GETOLEINTERFACE");
            if (ole) {
                MyITextDoc *doc = NULL;
                HRESULT hr = ole->lpVtbl->QueryInterface(ole, &MY_IID_ITextDocument, (void **)&doc);
                CHECK(hr == S_OK && doc != NULL, "QI(ITextDocument) hr=0x%08lx", (unsigned long)hr);
                if (doc) {
                    MyITextRange *sel = NULL, *rng = NULL;
                    doc->lpVtbl->GetSelection(doc, &sel);
                    doc->lpVtbl->Range(doc, 0, 0, &rng);
                    CHECK(sel != NULL && rng != NULL, "GetSelection/Range");
                    doc->lpVtbl->Release(doc);
                    ole->lpVtbl->Release(ole);
                    DestroyWindow(w);
                    w = NULL;
                    if (sel) {
                        BSTR b = (BSTR)(ULONG_PTR)0xdeadbeef;
                        hr = sel->lpVtbl->GetText(sel, NULL);
                        CHECK(hr == CO_E_RELEASED, "detached sel->GetText(NULL) hr=0x%08lx expected CO_E_RELEASED", (unsigned long)hr);
                        hr = sel->lpVtbl->GetText(sel, &b);
                        CHECK(hr == CO_E_RELEASED && b == NULL, "detached sel->GetText(&b) hr=0x%08lx b=%p", (unsigned long)hr, (void *)b);
                        sel->lpVtbl->Release(sel);
                    }
                    if (rng) {
                        BSTR b = (BSTR)(ULONG_PTR)0xdeadbeef;
                        hr = rng->lpVtbl->GetText(rng, NULL);
                        CHECK(hr == CO_E_RELEASED, "detached rng->GetText(NULL) hr=0x%08lx expected CO_E_RELEASED", (unsigned long)hr);
                        hr = rng->lpVtbl->GetText(rng, &b);
                        CHECK(hr == CO_E_RELEASED && b == NULL, "detached rng->GetText(&b) hr=0x%08lx b=%p", (unsigned long)hr, (void *)b);
                        rng->lpVtbl->Release(rng);
                    }
                } else {
                    ole->lpVtbl->Release(ole);
                }
            }
            if (w) DestroyWindow(w);
        }
    }
}

/* ---- 5. dmloader GetObject rejects MP3 & accepts RIFF WAVE ---- */
static const GUID MY_CLSID_DirectMusicLoader  = { 0xd2ac2892, 0xb39b, 0x11d1, { 0x87, 0x04, 0x00, 0x60, 0x08, 0x93, 0xb1, 0xbd } };
static const GUID MY_IID_IDirectMusicLoader8  = { 0x19e7c08c, 0x0a44, 0x4e6a, { 0xa1, 0x16, 0x59, 0x5a, 0x7c, 0xd5, 0xde, 0x8c } };
static const GUID MY_CLSID_DirectMusicSegment = { 0xd2ac2882, 0xb39b, 0x11d1, { 0x87, 0x04, 0x00, 0x60, 0x08, 0x93, 0xb1, 0xbd } };
static const GUID MY_IID_IDirectMusicSegment8 = { 0xc6784488, 0x41a3, 0x418f, { 0xaa, 0x15, 0xb3, 0x50, 0x93, 0xba, 0x42, 0xd4 } };

typedef struct {
    DWORD dwSize;
    DWORD dwValidData;
    GUID guidObject;
    GUID guidClass;
    FILETIME ftDate;
    DWORD dwVersionMS;
    DWORD dwVersionLS;
    WCHAR wszName[64];
    WCHAR wszCategory[64];
    WCHAR wszFileName[260];
    LONGLONG llMemLength;
    BYTE *pbMemData;
    IStream *pStream;
} MY_DMUS_OBJECTDESC;

typedef struct MyDMLoader MyDMLoader;
typedef struct MyDMLoaderVtbl {
    HRESULT (WINAPI *QueryInterface)(MyDMLoader *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(MyDMLoader *);
    ULONG   (WINAPI *Release)(MyDMLoader *);
    HRESULT (WINAPI *GetObject)(MyDMLoader *, MY_DMUS_OBJECTDESC *, REFIID, void **);
} MyDMLoaderVtbl;
struct MyDMLoader { const MyDMLoaderVtbl *lpVtbl; };

static void test_dmloader_segment_validation(void)
{
    static BYTE mp3_hdr[4] = { 0xFF, 0xFB, 0x92, 0x04 };
    static BYTE wav_ok[44] = {
        'R','I','F','F', 36,0,0,0, 'W','A','V','E',
        'f','m','t',' ', 16,0,0,0, 1,0, 1,0, 0x44,0xAC,0,0, 0x88,0x58,1,0, 2,0, 16,0,
        'd','a','t','a', 0,0,0,0
    };
#if !defined(_WIN64)
    MyDMLoader *loader = NULL;
    HRESULT hr = CoCreateInstance(&MY_CLSID_DirectMusicLoader, NULL, CLSCTX_INPROC_SERVER, &MY_IID_IDirectMusicLoader8, (void **)&loader);
    CHECK(hr == S_OK && loader != NULL, "CoCreateInstance(DirectMusicLoader) hr=0x%08lx", (unsigned long)hr);
    if (!loader) return;

    MY_DMUS_OBJECTDESC d;
    memset(&d, 0, sizeof(d));
    d.dwSize = sizeof(d);
    d.dwValidData = 0x2 | 0x400; /* DMUS_OBJ_CLASS | DMUS_OBJ_MEMORY */
    d.guidClass = MY_CLSID_DirectMusicSegment;
    d.pbMemData = mp3_hdr;
    d.llMemLength = sizeof(mp3_hdr);
    IUnknown *seg = (IUnknown *)(ULONG_PTR)0xdeadbeef;
    hr = loader->lpVtbl->GetObject(loader, &d, &MY_IID_IDirectMusicSegment8, (void **)&seg);
    CHECK(hr == (HRESULT)0x88781150u && seg == NULL,
          "GetObject(mp3) hr=0x%08lx seg=%p expected DMUS_E_UNSUPPORTED_STREAM+NULL", (unsigned long)hr, (void *)seg);

    d.pbMemData = wav_ok;
    d.llMemLength = sizeof(wav_ok);
    hr = loader->lpVtbl->GetObject(loader, &d, &MY_IID_IDirectMusicSegment8, (void **)&seg);
    CHECK(hr == S_OK && seg != NULL, "GetObject(wav) hr=0x%08lx seg=%p", (unsigned long)hr, (void *)seg);
    if (seg) seg->lpVtbl->Release(seg);
    loader->lpVtbl->Release(loader);
#else
    /* On Win11 x64 dmime.dll is 32-bit only; verify loader still instantiates cleanly. */
    MyDMLoader *loader = NULL;
    HRESULT hr = CoCreateInstance(&MY_CLSID_DirectMusicLoader, NULL, CLSCTX_INPROC_SERVER, &MY_IID_IDirectMusicLoader8, (void **)&loader);
    CHECK(hr == S_OK && loader != NULL, "CoCreateInstance(DirectMusicLoader x64) hr=0x%08lx", (unsigned long)hr);
    if (loader) loader->lpVtbl->Release(loader);
    (void)mp3_hdr; (void)wav_ok;
#endif
}

/* ---- 6. dwrite NFC composition in simple_shape ---- */
static const GUID MY_IID_IDWriteFactory = { 0xb859ee5a, 0xd838, 0x4b5b, { 0xa2, 0xe8, 0x1a, 0xdc, 0x7d, 0x93, 0xdb, 0x48 } };
typedef struct { UINT32 startPosition; UINT32 length; } MY_DWRITE_TEXT_RANGE;
typedef struct {
    void *fontFace;
    float fontEmSize;
    UINT32 glyphCount;
    const UINT16 *glyphIndices;
    const float *glyphAdvances;
    const void *glyphOffsets;
    BOOL isSideways;
    UINT32 bidiLevel;
} MY_DWRITE_GLYPH_RUN;

typedef struct MyDWriteRenderer MyDWriteRenderer;
typedef struct MyDWriteRendererVtbl {
    HRESULT (WINAPI *QueryInterface)(MyDWriteRenderer *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(MyDWriteRenderer *);
    ULONG   (WINAPI *Release)(MyDWriteRenderer *);
    HRESULT (WINAPI *IsPixelSnappingDisabled)(MyDWriteRenderer *, void *, BOOL *);
    HRESULT (WINAPI *GetCurrentTransform)(MyDWriteRenderer *, void *, void *);
    HRESULT (WINAPI *GetPixelsPerDip)(MyDWriteRenderer *, void *, float *);
    HRESULT (WINAPI *DrawGlyphRun)(MyDWriteRenderer *, void *, float, float, UINT32, const MY_DWRITE_GLYPH_RUN *, const void *, IUnknown *);
    HRESULT (WINAPI *DrawUnderline)(MyDWriteRenderer *, void *, float, float, const void *, IUnknown *);
    HRESULT (WINAPI *DrawStrikethrough)(MyDWriteRenderer *, void *, float, float, const void *, IUnknown *);
    HRESULT (WINAPI *DrawInlineObject)(MyDWriteRenderer *, void *, float, float, void *, BOOL, BOOL, IUnknown *);
} MyDWriteRendererVtbl;
struct MyDWriteRenderer {
    const MyDWriteRendererVtbl *lpVtbl;
    int runs;
    UINT32 counts[4];
};

static HRESULT WINAPI dr_qi(MyDWriteRenderer *r, REFIID i, void **p) { (void)i; *p = r; return S_OK; }
static ULONG WINAPI dr_ar(MyDWriteRenderer *r) { (void)r; return 2; }
static ULONG WINAPI dr_rl(MyDWriteRenderer *r) { (void)r; return 1; }
static HRESULT WINAPI dr_snap(MyDWriteRenderer *r, void *c, BOOL *d) { (void)r; (void)c; *d = FALSE; return S_OK; }
static HRESULT WINAPI dr_xform(MyDWriteRenderer *r, void *c, void *m) {
    float id[6] = { 1, 0, 0, 1, 0, 0 }; (void)r; (void)c; memcpy(m, id, sizeof(id)); return S_OK;
}
static HRESULT WINAPI dr_ppd(MyDWriteRenderer *r, void *c, float *p) { (void)r; (void)c; *p = 1.0f; return S_OK; }
static HRESULT WINAPI dr_glyphs(MyDWriteRenderer *r, void *c, float x, float y, UINT32 m, const MY_DWRITE_GLYPH_RUN *run, const void *d, IUnknown *e) {
    (void)c; (void)x; (void)y; (void)m; (void)d; (void)e;
    if (r->runs < 4) r->counts[r->runs] = run->glyphCount;
    r->runs++;
    return S_OK;
}
static HRESULT WINAPI dr_noop1(MyDWriteRenderer *r, void *c, float x, float y, const void *u, IUnknown *e) { (void)r; (void)c; (void)x; (void)y; (void)u; (void)e; return S_OK; }
static HRESULT WINAPI dr_noop2(MyDWriteRenderer *r, void *c, float x, float y, void *o, BOOL s, BOOL rt, IUnknown *e) { (void)r; (void)c; (void)x; (void)y; (void)o; (void)s; (void)rt; (void)e; return S_OK; }
static const MyDWriteRendererVtbl g_dr_vtbl = { dr_qi, dr_ar, dr_rl, dr_snap, dr_xform, dr_ppd, dr_glyphs, dr_noop1, dr_noop1, dr_noop2 };

static void test_dwrite_nfc_composition(void)
{
    HMODULE h = LoadLibraryA("dwrite.dll");
    CHECK(h != NULL, "LoadLibrary(dwrite)");
    if (!h) return;
    typedef HRESULT (WINAPI *dwcf_t)(UINT32, REFIID, IUnknown **);
    dwcf_t pCreate = (dwcf_t)GetProcAddress(h, "DWriteCreateFactory");
    CHECK(pCreate != NULL, "GetProcAddress(DWriteCreateFactory)");
    if (!pCreate) return;
    IUnknown *fac = NULL;
    HRESULT hr = pCreate(0 /* SHARED */, &MY_IID_IDWriteFactory, &fac);
    CHECK(hr == S_OK && fac != NULL, "DWriteCreateFactory hr=0x%08lx", (unsigned long)hr);
    if (!fac) return;
    void **fvt = *(void ***)fac;
    /* IDWriteFactory: slot 15 = CreateTextFormat, slot 18 = CreateTextLayout */
    typedef HRESULT (WINAPI *ctf_t)(void *, const WCHAR *, void *, UINT32, UINT32, UINT32, float, const WCHAR *, IUnknown **);
    typedef HRESULT (WINAPI *ctl_t)(void *, const WCHAR *, UINT32, IUnknown *, float, float, IUnknown **);
    IUnknown *fmt = NULL, *lay = NULL;
    hr = ((ctf_t)fvt[15])(fac, L"Tahoma", NULL, 400, 0, 5, 10.0f, L"en-us", &fmt);
    CHECK(hr == S_OK && fmt != NULL, "CreateTextFormat hr=0x%08lx", (unsigned long)hr);
    if (fmt) {
        static const WCHAR str[] = { 'a', 'e', 0x0300, 'd', 0 };
        hr = ((ctl_t)fvt[18])(fac, str, 4, fmt, 500.0f, 1000.0f, &lay);
        CHECK(hr == S_OK && lay != NULL, "CreateTextLayout hr=0x%08lx", (unsigned long)hr);
        if (lay) {
            void **lvt = *(void ***)lay;
            /* IDWriteTextLayout: IUnknown(3)+IDWriteTextFormat(25)=28; +8=36 SetUnderline, +30=58 Draw */
            typedef HRESULT (WINAPI *su_t)(void *, BOOL, MY_DWRITE_TEXT_RANGE);
            typedef HRESULT (WINAPI *draw_t)(void *, void *, MyDWriteRenderer *, float, float);
            MY_DWRITE_TEXT_RANGE rng = { 0, 2 };
            hr = ((su_t)lvt[36])(lay, TRUE, rng);
            CHECK(hr == S_OK, "SetUnderline hr=0x%08lx", (unsigned long)hr);
            MyDWriteRenderer rend = { &g_dr_vtbl, 0, { 0, 0, 0, 0 } };
            hr = ((draw_t)lvt[58])(lay, NULL, &rend, 0.0f, 0.0f);
            CHECK(hr == S_OK && rend.runs == 2 && rend.counts[0] == 2 && rend.counts[1] == 1,
                  "dwrite NFC Draw hr=0x%08lx runs=%d counts=[%u,%u]",
                  (unsigned long)hr, rend.runs, rend.counts[0], rend.counts[1]);
            lay->lpVtbl->Release(lay);
        }
        fmt->lpVtbl->Release(fmt);
    }
    fac->lpVtbl->Release(fac);
}

/* ---- 7. usp10 Arabic visual-LTR (!fRTL) symmetry ---- */
static void test_usp10_arabic_visual_ltr(void)
{
    HMODULE husp = LoadLibraryA("usp10.dll");
    CHECK(husp != NULL, "LoadLibrary(usp10)");
    if (!husp) return;
    typedef HRESULT (WINAPI *sio_t)(const WCHAR *, int, int, const SCRIPT_CONTROL *, const SCRIPT_STATE *, SCRIPT_ITEM *, OPENTYPE_TAG *, int *);
    typedef HRESULT (WINAPI *sso_t)(HDC, SCRIPT_CACHE *, SCRIPT_ANALYSIS *, OPENTYPE_TAG, OPENTYPE_TAG, int *, TEXTRANGE_PROPERTIES **, int,
                                    const WCHAR *, int, int, WORD *, SCRIPT_CHARPROP *, WORD *, SCRIPT_GLYPHPROP *, int *);
    typedef HRESULT (WINAPI *sfc_t)(SCRIPT_CACHE *);
    sio_t pItemize = (sio_t)GetProcAddress(husp, "ScriptItemizeOpenType");
    sso_t pShape   = (sso_t)GetProcAddress(husp, "ScriptShapeOpenType");
    sfc_t pFree    = (sfc_t)GetProcAddress(husp, "ScriptFreeCache");
    CHECK(pItemize && pShape && pFree, "usp10 GetProcAddress");
    if (!pItemize || !pShape || !pFree) return;

    HDC hdc = CreateCompatibleDC(NULL);
    HFONT hf = CreateFontA(-16, 0, 0, 0, FW_NORMAL, 0, 0, 0, DEFAULT_CHARSET, 0, 0, 0, 0, "DejaVu Sans");
    HFONT old = (HFONT)SelectObject(hdc, hf);
    static const WCHAR arab[4] = { 0x0633, 0x0644, 0x0627, 0x0645 };
    static const WCHAR arab_rev[4] = { 0x0645, 0x0627, 0x0644, 0x0633 };
    SCRIPT_CONTROL ctrl; SCRIPT_STATE st;
    SCRIPT_ITEM items[8]; OPENTYPE_TAG tags[8];
    int nitems = 0;
    memset(&ctrl, 0, sizeof(ctrl)); memset(&st, 0, sizeof(st));
    HRESULT hr = pItemize(arab, 4, 8, &ctrl, &st, items, tags, &nitems);
    CHECK(hr == S_OK && nitems >= 1 && items[0].a.fRTL, "ScriptItemizeOpenType(Arabic) hr=0x%08lx n=%d rtl=%u",
          (unsigned long)hr, nitems, (unsigned)items[0].a.fRTL);
    if (hr == S_OK && nitems >= 1) {
        SCRIPT_CACHE sc = NULL;
        WORD lc1[4], lc2[4], gl1[8], gl2[8];
        SCRIPT_CHARPROP cp1[4], cp2[4];
        SCRIPT_GLYPHPROP gp1[8], gp2[8];
        int ng1 = 0, ng2 = 0;
        hr = pShape(hdc, &sc, &items[0].a, tags[0], 0, NULL, NULL, 0, arab, 4, 8, lc1, cp1, gl1, gp1, &ng1);
        CHECK(hr == S_OK && ng1 == 3 && lc1[0] == 2 && lc1[1] == 1 && lc1[2] == 1 && lc1[3] == 0,
              "Arabic RTL shape hr=0x%08lx ng=%d lc=[%u,%u,%u,%u]",
              (unsigned long)hr, ng1, lc1[0], lc1[1], lc1[2], lc1[3]);
        items[0].a.fRTL = 0;
        items[0].a.fLogicalOrder = 0;
        hr = pShape(hdc, &sc, &items[0].a, tags[0], 0, NULL, NULL, 0, arab_rev, 4, 8, lc2, cp2, gl2, gp2, &ng2);
        CHECK(hr == S_OK && ng2 == ng1 && lc2[0] == 0 && lc2[1] == 1 && lc2[2] == 1 && lc2[3] == 2 &&
              gl2[0] == gl1[0] && gl2[1] == gl1[1] && gl2[2] == gl1[2],
              "Arabic visual-LTR shape hr=0x%08lx ng=%d lc=[%u,%u,%u,%u]",
              (unsigned long)hr, ng2, lc2[0], lc2[1], lc2[2], lc2[3]);

        /* Review #427 F3: visual-LTR Arabic reversal must preserve UTF-16 surrogate pairs (1 glyph, not 2). */
        static const WCHAR arab_sur[4] = { 0x0645, 0xD83B, 0xDE00, 0x0633 };
        WORD lc3[4], gl3[8];
        SCRIPT_CHARPROP cp3[4];
        SCRIPT_GLYPHPROP gp3[8];
        int ng3 = 0;
        items[0].a.fRTL = 0;
        items[0].a.fLogicalOrder = 0;
        hr = pShape(hdc, &sc, &items[0].a, tags[0], 0, NULL, NULL, 0, arab_sur, 4, 8, lc3, cp3, gl3, gp3, &ng3);
        CHECK(hr == S_OK && ng3 == 3 && lc3[0] == 0 && lc3[1] == 1 && lc3[2] == 1 && lc3[3] == 2,
              "Arabic visual-LTR surrogate hr=0x%08lx ng=%d lc=[%u,%u,%u,%u]",
              (unsigned long)hr, ng3, lc3[0], lc3[1], lc3[2], lc3[3]);
        pFree(&sc);
    }
    SelectObject(hdc, old);
    DeleteObject(hf);
    DeleteDC(hdc);
}

/* ---- 7b. gdi32 bare-filename AddFontResourceExW WoW64 parity ---- */
static void test_gdi32_bare_font_sysnative(void)
{
    HDC hdc = CreateCompatibleDC(NULL);
    HFONT hf = CreateFontA(-16, 0, 0, 0, FW_NORMAL, 0, 0, 0, DEFAULT_CHARSET, 0, 0, 0, 0, "DejaVu Sans");
    HFONT old = (HFONT)SelectObject(hdc, hf);
    DWORD sz = GetFontData(hdc, 0, 0, NULL, 0);
    if (sz != GDI_ERROR && sz > 256) {
        BYTE *buf = (BYTE *)malloc(sz);
        if (buf && GetFontData(hdc, 0, 0, buf, sz) == sz) {
            WCHAR sysdir[MAX_PATH], dst[MAX_PATH];
            GetSystemDirectoryW(sysdir, MAX_PATH);
            swprintf(dst, MAX_PATH, L"%ls\\w1440_bare_test.ttf", sysdir);
            HANDLE f = CreateFileW(dst, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            if (f != INVALID_HANDLE_VALUE) {
                DWORD nw = 0;
                WriteFile(f, buf, sz, &nw, NULL);
                CloseHandle(f);
                /* On i386 WoW64, dst was redirected to SysWOW64; bare filename must NOT redirect (returns 0 on Win11).
                 * On x64, dst is in real System32; bare filename succeeds (> 0). */
                int cnt = AddFontResourceExW(L"w1440_bare_test.ttf", FR_PRIVATE, NULL);
#if !defined(_WIN64)
                CHECK(cnt == 0, "i386 WoW64 bare AddFontResourceExW returned %d expected 0", cnt);
                int full_cnt = AddFontResourceExW(dst, FR_PRIVATE, NULL);
                CHECK(full_cnt > 0, "i386 full-path AddFontResourceExW returned %d", full_cnt);
                if (full_cnt > 0) RemoveFontResourceExW(dst, FR_PRIVATE, NULL);
#else
                CHECK(cnt > 0, "x64 bare AddFontResourceExW returned %d expected >0", cnt);
                if (cnt > 0) RemoveFontResourceExW(L"w1440_bare_test.ttf", FR_PRIVATE, NULL);
#endif
                DeleteFileW(dst);
            }
        }
        free(buf);
    }
    SelectObject(hdc, old);
    DeleteObject(hf);
    DeleteDC(hdc);
}

/* ---- 8, 9, 10. AeDebug registry + SEC_IMAGE debug events + dbghelp WoW64 system32 ---- */
static void test_aedebug_key(void)
{
    HKEY hk = NULL;
    LONG r = RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software\\Microsoft\\Windows NT\\CurrentVersion\\AeDebug", 0, KEY_READ, &hk);
    CHECK(r == ERROR_SUCCESS && hk != NULL, "RegOpenKeyExA(AeDebug) err=%ld", (long)r);
    if (hk) RegCloseKey(hk);
}

/* Review #427 F2: map SEC_IMAGE on a ThreadHideFromDebugger thread, then unmap on a normal thread -> 0 UNLOAD_DLL events. */
typedef struct { void *view; } HiddenMapArg;
static DWORD WINAPI hidden_map_thread(LPVOID param)
{
    HiddenMapArg *a = (HiddenMapArg *)param;
    typedef LONG (NTAPI *nsit_t)(HANDLE, ULONG, PVOID, ULONG);
    nsit_t pNsit = (nsit_t)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtSetInformationThread");
    if (pNsit) pNsit((HANDLE)(LONG_PTR)-2, 17 /* ThreadHideFromDebugger */, NULL, 0);
    WCHAR path[MAX_PATH];
    GetSystemDirectoryW(path, MAX_PATH);
    wcscat(path, L"\\dwrite.dll");
    HANDLE f = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (f != INVALID_HANDLE_VALUE) {
        HANDLE m = CreateFileMappingW(f, NULL, SEC_IMAGE | PAGE_READONLY, 0, 0, NULL);
        if (m) {
            a->view = MapViewOfFile(m, FILE_MAP_READ, 0, 0, 0);
            CloseHandle(m);
        }
        CloseHandle(f);
    }
    return 0;
}

static int run_dbg_child(void)
{
    WCHAR path[MAX_PATH];
    GetSystemDirectoryW(path, MAX_PATH);
    wcscat(path, L"\\usp10.dll");
    HANDLE f = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (f == INVALID_HANDLE_VALUE) return 11;
    HANDLE m = CreateFileMappingW(f, NULL, SEC_IMAGE | PAGE_READONLY, 0, 0, NULL);
    if (!m) { CloseHandle(f); return 12; }
    void *v = MapViewOfFile(m, FILE_MAP_READ, 0, 0, 0);
    if (!v) { CloseHandle(m); CloseHandle(f); return 13; }
    CloseHandle(f);
    CloseHandle(m);
    UnmapViewOfFile(v);

    /* Hidden thread maps dwrite.dll SEC_IMAGE; main (unhidden) thread unmaps it. */
    HiddenMapArg ha = { NULL };
    HANDLE ht = CreateThread(NULL, 0, hidden_map_thread, &ha, 0, NULL);
    if (ht) {
        WaitForSingleObject(ht, 5000);
        CloseHandle(ht);
    }
    if (ha.view) UnmapViewOfFile(ha.view);

#if !defined(_WIN64)
    /* On i386 WoW64, mapping a 64-bit SEC_IMAGE via sysnative must NOT fire LOAD_DLL_DEBUG_EVENT. */
    f = CreateFileW(L"C:\\windows\\sysnative\\oleacc.dll", GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (f != INVALID_HANDLE_VALUE) {
        m = CreateFileMappingW(f, NULL, SEC_IMAGE | PAGE_READONLY, 0, 0, NULL);
        if (m) {
            v = MapViewOfFile(m, FILE_MAP_READ, 0, 0, 0);
            if (v) UnmapViewOfFile(v);
            CloseHandle(m);
        }
        CloseHandle(f);
    }
#endif
    return 0;
}

typedef struct {
    int sys32_dlls;
    int wow64_dlls;
} DbgModCounts;

static BOOL CALLBACK enum_mod_cb(PCWSTR name, DWORD64 base, ULONG size, PVOID ctx)
{
    DbgModCounts *c = (DbgModCounts *)ctx;
    (void)base; (void)size;
    size_t len = wcslen(name);
    if (len >= 4 && _wcsicmp(name + len - 4, L".exe") == 0) return TRUE;
    if (_wcsnicmp(name, L"C:\\windows\\system32\\", 20) == 0) c->sys32_dlls++;
    if (_wcsnicmp(name, L"C:\\windows\\syswow64\\", 20) == 0) c->wow64_dlls++;
    return TRUE;
}

typedef BOOL (CALLBACK *MY_ENUM_MOD_CBW64)(PCWSTR, DWORD64, ULONG, PVOID);

static void test_debugger_sec_image_and_dbghelp(const char *exe)
{
    HMODULE hps = LoadLibraryA("psapi.dll");
    HMODULE hdbg = LoadLibraryA("dbghelp.dll");
    typedef DWORD (WINAPI *gmfn_t)(HANDLE, LPVOID, LPWSTR, DWORD);
    typedef BOOL  (WINAPI *elmw64_t)(HANDLE, MY_ENUM_MOD_CBW64, PVOID);
    gmfn_t pGetMappedFileNameW = hps ? (gmfn_t)GetProcAddress(hps, "GetMappedFileNameW") : NULL;
    elmw64_t pEnumLoadedModsW64 = hdbg ? (elmw64_t)GetProcAddress(hdbg, "EnumerateLoadedModulesW64") : NULL;
    CHECK(pGetMappedFileNameW && pEnumLoadedModsW64, "Load psapi/dbghelp procs");
    if (!pGetMappedFileNameW || !pEnumLoadedModsW64) return;

    char cmd[MAX_PATH + 64];
    snprintf(cmd, sizeof(cmd), "\"%s\" --dbg-child", exe);
    STARTUPINFOA si; PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si)); memset(&pi, 0, sizeof(pi));
    si.cb = sizeof(si);
    BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, FALSE, DEBUG_PROCESS, NULL, NULL, &si, &pi);
    CHECK(ok, "CreateProcess(DEBUG_PROCESS) err=%lu", (unsigned long)GetLastError());
    if (!ok) return;

    void *oleaut_base = NULL;
    int oleaut_loaded = 0, oleaut_unloaded = 0, oleacc_loaded = 0;
    int dwrite_loaded = 0, total_unloads = 0;
    int checked_dbghelp = 0;
    typedef LONG (NTAPI *nmvos_t)(HANDLE, HANDLE, PVOID *, ULONG_PTR, SIZE_T, PLARGE_INTEGER, PSIZE_T, ULONG, ULONG, ULONG);
    typedef LONG (NTAPI *nuvos_t)(HANDLE, PVOID);
    nmvos_t pNtMapView = (nmvos_t)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtMapViewOfSection");
    nuvos_t pNtUnmapView = (nuvos_t)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtUnmapViewOfSection");
    for (;;) {
        DEBUG_EVENT ev;
        if (!WaitForDebugEvent(&ev, 10000)) {
            CHECK(0, "WaitForDebugEvent timed out");
            break;
        }
        if (ev.dwDebugEventCode == LOAD_DLL_DEBUG_EVENT) {
            WCHAR mod[MAX_PATH];
            mod[0] = 0;
            if (pGetMappedFileNameW(pi.hProcess, ev.u.LoadDll.lpBaseOfDll, mod, MAX_PATH)) {
                const WCHAR *bn = wcsrchr(mod, '\\');
                bn = bn ? bn + 1 : mod;
                if (_wcsicmp(bn, L"usp10.dll") == 0) { oleaut_base = ev.u.LoadDll.lpBaseOfDll; oleaut_loaded++; }
                if (_wcsicmp(bn, L"oleacc.dll") == 0) oleacc_loaded++;
                if (_wcsicmp(bn, L"dwrite.dll") == 0) dwrite_loaded++;
            }
            if (ev.u.LoadDll.hFile) CloseHandle(ev.u.LoadDll.hFile);
        } else if (ev.dwDebugEventCode == UNLOAD_DLL_DEBUG_EVENT) {
            total_unloads++;
            if (oleaut_base && ev.u.UnloadDll.lpBaseOfDll == oleaut_base) oleaut_unloaded++;
        } else if (ev.dwDebugEventCode == EXCEPTION_DEBUG_EVENT && !checked_dbghelp &&
                   ev.u.Exception.ExceptionRecord.ExceptionCode == EXCEPTION_BREAKPOINT) {
            checked_dbghelp = 1;
            DbgModCounts mc = { 0, 0 };
            BOOL er = pEnumLoadedModsW64(pi.hProcess, enum_mod_cb, &mc);
            CHECK(er && mc.sys32_dlls >= 2 && mc.wow64_dlls == 0,
                  "EnumerateLoadedModulesW64 er=%d sys32=%d wow64=%d", er, mc.sys32_dlls, mc.wow64_dlls);

            /* Review #427 F1: remote NtMapViewOfSection/NtUnmapViewOfSection of SEC_IMAGE from debugger
             * onto paused debuggee must NOT deadlock tt-hbroker or emit spurious LOAD/UNLOAD_DLL events. */
            if (pNtMapView && pNtUnmapView) {
                WCHAR rpath[MAX_PATH];
                GetSystemDirectoryW(rpath, MAX_PATH);
                wcscat(rpath, L"\\dwrite.dll");
                HANDLE rf = CreateFileW(rpath, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
                if (rf != INVALID_HANDLE_VALUE) {
                    HANDLE rsec = CreateFileMappingW(rf, NULL, SEC_IMAGE | PAGE_READONLY, 0, 0, NULL);
                    CloseHandle(rf);
                    if (rsec) {
                        PVOID rbase = NULL;
                        SIZE_T rsz = 0;
                        LONG st = pNtMapView(rsec, pi.hProcess, &rbase, 0, 0, NULL, &rsz, 2 /* ViewUnmap */, 0, PAGE_READONLY);
                        CHECK(st >= 0 && rbase != NULL, "remote NtMapViewOfSection(SEC_IMAGE) st=0x%08lx base=%p", (unsigned long)st, rbase);
                        if (st >= 0 && rbase) {
                            LONG ust = pNtUnmapView(pi.hProcess, rbase);
                            CHECK(ust == 0, "remote NtUnmapViewOfSection(SEC_IMAGE) st=0x%08lx", (unsigned long)ust);
                        }
                        CloseHandle(rsec);
                    }
                }
            }
        } else if (ev.dwDebugEventCode == CREATE_PROCESS_DEBUG_EVENT) {
            if (ev.u.CreateProcessInfo.hFile) CloseHandle(ev.u.CreateProcessInfo.hFile);
        } else if (ev.dwDebugEventCode == EXIT_PROCESS_DEBUG_EVENT) {
            ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, DBG_CONTINUE);
            break;
        }
        ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, DBG_CONTINUE);
    }
    WaitForSingleObject(pi.hProcess, 5000);
    DWORD ec = 99;
    GetExitCodeProcess(pi.hProcess, &ec);
    CHECK(ec == 0, "dbg child exit=%lu", (unsigned long)ec);
    CHECK(oleaut_loaded == 1 && oleaut_unloaded == 1,
          "SEC_IMAGE usp10.dll events loaded=%d unloaded=%d", oleaut_loaded, oleaut_unloaded);
    CHECK(dwrite_loaded == 0 && total_unloads == 1,
          "hidden/remote SEC_IMAGE must not emit LOAD/UNLOAD_DLL (dwrite_loaded=%d total_unloads=%d)", dwrite_loaded, total_unloads);
#if !defined(_WIN64)
    CHECK(oleacc_loaded == 0, "i386 WoW64 sysnative 64-bit oleacc.dll must not fire LOAD_DLL (got %d)", oleacc_loaded);
#else
    (void)oleacc_loaded;
#endif
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
}

int main(int argc, char **argv)
{
    if (argc >= 2 && strcmp(argv[1], "--dbg-child") == 0)
        return run_dbg_child();

    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    test_dispcall_stdcall_arity();
    test_scrrun_hashval_nan();
    test_vbscript_divzero();
    test_richedit_fixes();
    test_dmloader_segment_validation();
    test_dwrite_nfc_composition();
    test_usp10_arabic_visual_ltr();
    test_gdi32_bare_font_sysnative();
    test_aedebug_key();
    test_debugger_sec_image_and_dbghelp(argv[0]);
    CoUninitialize();

    if (g_fail) {
        fprintf(stderr, "TEST_P2_I386_MISC_BURN_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_P2_I386_MISC_BURN_1440 OK\n");
    return 0;
}
