/*
 * Dual-arch regression test for P3 fixes:
 *  1. S-M (src/p2_web_script_classes.cpp, src/ieframe_webbrowser.cpp):
 *     - WebBrowser IPersistStreamInit & IPersistStorage round-trip of design-time state
 *       (extent, Silent, Offline, RegisterAsBrowser, RegisterAsDropTarget, MenuBar,
 *       AddressBar, StatusBar, ToolBar, TheaterMode, FullScreen, dirty tracking,
 *       exact 156-byte stream sizing, back-to-back stream positioning).
 *     - ScriptControl IPersistStreamInit round-trip on i386 (Language, Timeout, AllowUI,
 *       UseSafeSubset, dirty tracking, GetSizeMax, InitNew, immediate Eval after Load,
 *       corrupt/truncated stream rejection); REGDB_E_CLASSNOTREG parity on x64.
 *  2. log-cap (src/ws2_32_sock.cpp):
 *     - Per-thread WSASend trace budget under TITANIA_DEBUG=2: thread 1 burning past its
 *       200-line cap does not hide a late thread's WSASend log line.
 *  3. EN-2 (src/rtl_env.cpp):
 *     - RtlSetEnvironmentVariable duplicate replacement/deletion & sorted insertion +
 *       unreadable block raises STATUS_ACCESS_VIOLATION.
 *     - RtlCreateEnvironment(TRUE) raises STATUS_ACCESS_VIOLATION when PEB environment
 *       block is unreadable, while RtlCreateEnvironment(FALSE) succeeds cleanly.
 */
#define COBJMACROS
#include <winsock2.h>
#include <windows.h>
#include <ole2.h>
#include <exdisp.h>
#include <setjmp.h>
#include <stdio.h>
#include <string.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

/* ---- Minimal IScriptControl C vtable (i386 msscript.ocx) ---- */
static const GUID MY_CLSID_ScriptControl = {
    0x0e59f1d5, 0x1fbe, 0x11d0, { 0x8f, 0xf2, 0x00, 0xa0, 0xd1, 0x00, 0x38, 0xbc }
};
static const GUID MY_IID_IScriptControl = {
    0x0e59f1d3, 0x1fbe, 0x11d0, { 0x8f, 0xf2, 0x00, 0xa0, 0xd1, 0x00, 0x38, 0xbc }
};

typedef struct IScriptControl_t IScriptControl_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IScriptControl_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IScriptControl_t *);
    ULONG   (WINAPI *Release)(IScriptControl_t *);
    HRESULT (WINAPI *GetTypeInfoCount)(IScriptControl_t *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IScriptControl_t *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(IScriptControl_t *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IScriptControl_t *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *get_Language)(IScriptControl_t *, BSTR *);
    HRESULT (WINAPI *put_Language)(IScriptControl_t *, BSTR);
    HRESULT (WINAPI *get_State)(IScriptControl_t *, LONG *);
    HRESULT (WINAPI *put_State)(IScriptControl_t *, LONG);
    HRESULT (WINAPI *put_SitehWnd)(IScriptControl_t *, LONG);
    HRESULT (WINAPI *get_SitehWnd)(IScriptControl_t *, LONG *);
    HRESULT (WINAPI *get_Timeout)(IScriptControl_t *, LONG *);
    HRESULT (WINAPI *put_Timeout)(IScriptControl_t *, LONG);
    HRESULT (WINAPI *get_AllowUI)(IScriptControl_t *, VARIANT_BOOL *);
    HRESULT (WINAPI *put_AllowUI)(IScriptControl_t *, VARIANT_BOOL);
    HRESULT (WINAPI *get_UseSafeSubset)(IScriptControl_t *, VARIANT_BOOL *);
    HRESULT (WINAPI *put_UseSafeSubset)(IScriptControl_t *, VARIANT_BOOL);
    HRESULT (WINAPI *get_Modules)(IScriptControl_t *, void **);
    HRESULT (WINAPI *get_Error)(IScriptControl_t *, void **);
    HRESULT (WINAPI *get_CodeObject)(IScriptControl_t *, IDispatch **);
    HRESULT (WINAPI *get_Procedures)(IScriptControl_t *, void **);
    HRESULT (WINAPI *_AboutBox)(IScriptControl_t *);
    HRESULT (WINAPI *AddObject)(IScriptControl_t *, BSTR, IDispatch *, VARIANT_BOOL);
    HRESULT (WINAPI *Reset)(IScriptControl_t *);
    HRESULT (WINAPI *AddCode)(IScriptControl_t *, BSTR);
    HRESULT (WINAPI *Eval)(IScriptControl_t *, BSTR, VARIANT *);
    HRESULT (WINAPI *ExecuteStatement)(IScriptControl_t *, BSTR);
    HRESULT (WINAPI *Run)(IScriptControl_t *, BSTR, SAFEARRAY **, VARIANT *);
} IScriptControl_vtbl;
struct IScriptControl_t { const IScriptControl_vtbl *lpVtbl; };

/* ---- 1A. WebBrowser design-time state persistence ---- */
static void test_webbrowser_persist(void)
{
    IWebBrowser2 *wb1 = NULL, *wb2 = NULL, *wb3 = NULL, *wb4 = NULL;
    IOleObject *ole1 = NULL, *ole2 = NULL, *ole3 = NULL, *ole4 = NULL;
    IPersistStreamInit *psi1 = NULL, *psi2 = NULL, *psi3 = NULL;
    IPersistStorage *pst1 = NULL, *pst4 = NULL;
    IStream *stm = NULL;
    IStorage *stg = NULL, *empty_stg = NULL;

    CHECK(CoCreateInstance(&CLSID_WebBrowser, NULL, CLSCTX_INPROC_SERVER, &IID_IWebBrowser2, (void **)&wb1) == S_OK && wb1,
          "wb1 CoCreateInstance");
    if (!wb1) return;
    CHECK(IWebBrowser2_QueryInterface(wb1, &IID_IOleObject, (void **)&ole1) == S_OK && ole1, "wb1 QI IOleObject");
    CHECK(IWebBrowser2_QueryInterface(wb1, &IID_IPersistStreamInit, (void **)&psi1) == S_OK && psi1, "wb1 QI PSI");
    CHECK(IWebBrowser2_QueryInterface(wb1, &IID_IPersistStorage, (void **)&pst1) == S_OK && pst1, "wb1 QI PStg");

    CHECK(IPersistStreamInit_IsDirty(psi1) == S_FALSE, "wb1 initial PSI IsDirty == S_FALSE");
    CHECK(IPersistStorage_IsDirty(pst1) == S_FALSE, "wb1 initial PStg IsDirty == S_FALSE");

    SIZEL ext1 = { 12345, 6789 };
    CHECK(IOleObject_SetExtent(ole1, DVASPECT_CONTENT, &ext1) == S_OK, "wb1 SetExtent");
    CHECK(IWebBrowser2_put_Silent(wb1, VARIANT_TRUE) == S_OK, "wb1 put_Silent");
    CHECK(IWebBrowser2_put_Offline(wb1, VARIANT_TRUE) == S_OK, "wb1 put_Offline");
    CHECK(IWebBrowser2_put_RegisterAsBrowser(wb1, VARIANT_TRUE) == S_OK, "wb1 put_RegisterAsBrowser");
    CHECK(IWebBrowser2_put_RegisterAsDropTarget(wb1, VARIANT_FALSE) == S_OK, "wb1 put_RegisterAsDropTarget");
    CHECK(IWebBrowser2_put_MenuBar(wb1, VARIANT_FALSE) == S_OK, "wb1 put_MenuBar");
    CHECK(IWebBrowser2_put_AddressBar(wb1, VARIANT_FALSE) == S_OK, "wb1 put_AddressBar");
    CHECK(IWebBrowser2_put_StatusBar(wb1, VARIANT_FALSE) == S_OK, "wb1 put_StatusBar");
    CHECK(IWebBrowser2_put_ToolBar(wb1, 0) == S_OK, "wb1 put_ToolBar");
    CHECK(IWebBrowser2_put_TheaterMode(wb1, VARIANT_TRUE) == S_OK, "wb1 put_TheaterMode");
    CHECK(IWebBrowser2_put_FullScreen(wb1, VARIANT_TRUE) == S_OK, "wb1 put_FullScreen");

    CHECK(IPersistStreamInit_IsDirty(psi1) == S_OK, "wb1 dirty PSI after setters");
    CHECK(IPersistStorage_IsDirty(pst1) == S_OK, "wb1 dirty PStg after setters");

    CHECK(CreateStreamOnHGlobal(NULL, TRUE, &stm) == S_OK && stm, "CreateStreamOnHGlobal wb");
    CHECK(IPersistStreamInit_Save(psi1, stm, TRUE) == S_OK, "wb1 PSI Save");
    CHECK(IPersistStreamInit_IsDirty(psi1) == S_FALSE, "wb1 clean after Save(TRUE)");

    LARGE_INTEGER zero = { .QuadPart = 0 };
    ULARGE_INTEGER pos = { .QuadPart = 0 };
    CHECK(IStream_Seek(stm, zero, STREAM_SEEK_CUR, &pos) == S_OK && pos.QuadPart == 156,
          "wb1 fresh save is 156 bytes (got %llu)", (unsigned long long)pos.QuadPart);

    /* Save a second control back-to-back into the same stream */
    CHECK(CoCreateInstance(&CLSID_WebBrowser, NULL, CLSCTX_INPROC_SERVER, &IID_IWebBrowser2, (void **)&wb2) == S_OK && wb2,
          "wb2 CoCreateInstance");
    CHECK(IWebBrowser2_QueryInterface(wb2, &IID_IOleObject, (void **)&ole2) == S_OK && ole2, "wb2 QI IOleObject");
    CHECK(IWebBrowser2_QueryInterface(wb2, &IID_IPersistStreamInit, (void **)&psi2) == S_OK && psi2, "wb2 QI PSI");
    SIZEL ext2 = { 2222, 3333 };
    CHECK(IOleObject_SetExtent(ole2, DVASPECT_CONTENT, &ext2) == S_OK, "wb2 SetExtent");
    CHECK(IWebBrowser2_put_Silent(wb2, VARIANT_FALSE) == S_OK, "wb2 put_Silent");
    CHECK(IWebBrowser2_put_Offline(wb2, VARIANT_TRUE) == S_OK, "wb2 put_Offline");
    CHECK(IPersistStreamInit_Save(psi2, stm, TRUE) == S_OK, "wb2 PSI Save");
    CHECK(IStream_Seek(stm, zero, STREAM_SEEK_CUR, &pos) == S_OK && pos.QuadPart == 312,
          "wb1+wb2 back-to-back save is 312 bytes (got %llu)", (unsigned long long)pos.QuadPart);

    /* Load both back sequentially into fresh controls */
    CHECK(IStream_Seek(stm, zero, STREAM_SEEK_SET, NULL) == S_OK, "wb rewind");
    CHECK(CoCreateInstance(&CLSID_WebBrowser, NULL, CLSCTX_INPROC_SERVER, &IID_IWebBrowser2, (void **)&wb3) == S_OK && wb3,
          "wb3 CoCreateInstance");
    CHECK(IWebBrowser2_QueryInterface(wb3, &IID_IOleObject, (void **)&ole3) == S_OK && ole3, "wb3 QI IOleObject");
    CHECK(IWebBrowser2_QueryInterface(wb3, &IID_IPersistStreamInit, (void **)&psi3) == S_OK && psi3, "wb3 QI PSI");
    CHECK(IPersistStreamInit_Load(psi3, stm) == S_OK, "wb3 PSI Load");
    CHECK(IStream_Seek(stm, zero, STREAM_SEEK_CUR, &pos) == S_OK && pos.QuadPart == 156,
          "wb3 Load consumed exact 156 bytes (pos=%llu)", (unsigned long long)pos.QuadPart);

    SIZEL got_ext = { 0, 0 };
    VARIANT_BOOL vb = 0;
    int tb = -1;
    CHECK(IOleObject_GetExtent(ole3, DVASPECT_CONTENT, &got_ext) == S_OK && got_ext.cx == 12345 && got_ext.cy == 6789,
          "wb3 extent=%ld,%ld", (long)got_ext.cx, (long)got_ext.cy);
    CHECK(IWebBrowser2_get_Silent(wb3, &vb) == S_OK && vb == VARIANT_TRUE, "wb3 Silent");
    CHECK(IWebBrowser2_get_Offline(wb3, &vb) == S_OK && vb == VARIANT_TRUE, "wb3 Offline");
    CHECK(IWebBrowser2_get_RegisterAsBrowser(wb3, &vb) == S_OK && vb == VARIANT_TRUE, "wb3 RegisterAsBrowser");
    CHECK(IWebBrowser2_get_RegisterAsDropTarget(wb3, &vb) == S_OK && vb == VARIANT_FALSE, "wb3 RegisterAsDropTarget");
    CHECK(IWebBrowser2_get_MenuBar(wb3, &vb) == S_OK && vb == VARIANT_FALSE, "wb3 MenuBar");
    CHECK(IWebBrowser2_get_AddressBar(wb3, &vb) == S_OK && vb == VARIANT_FALSE, "wb3 AddressBar");
    CHECK(IWebBrowser2_get_StatusBar(wb3, &vb) == S_OK && vb == VARIANT_FALSE, "wb3 StatusBar");
    CHECK(IWebBrowser2_get_ToolBar(wb3, &tb) == S_OK && tb == 0, "wb3 ToolBar=%d", tb);
    CHECK(IWebBrowser2_get_TheaterMode(wb3, &vb) == S_OK && vb == VARIANT_TRUE, "wb3 TheaterMode");
    CHECK(IWebBrowser2_get_FullScreen(wb3, &vb) == S_OK && vb == VARIANT_TRUE, "wb3 FullScreen");
    CHECK(IPersistStreamInit_IsDirty(psi3) == S_FALSE, "wb3 clean after Load");

    /* Load second record from same stream */
    CHECK(CoCreateInstance(&CLSID_WebBrowser, NULL, CLSCTX_INPROC_SERVER, &IID_IWebBrowser2, (void **)&wb4) == S_OK && wb4,
          "wb4 CoCreateInstance");
    CHECK(IWebBrowser2_QueryInterface(wb4, &IID_IOleObject, (void **)&ole4) == S_OK && ole4, "wb4 QI IOleObject");
    IPersistStreamInit *psi4 = NULL;
    CHECK(IWebBrowser2_QueryInterface(wb4, &IID_IPersistStreamInit, (void **)&psi4) == S_OK && psi4, "wb4 QI PSI");
    CHECK(IPersistStreamInit_Load(psi4, stm) == S_OK, "wb4 PSI Load second");
    CHECK(IOleObject_GetExtent(ole4, DVASPECT_CONTENT, &got_ext) == S_OK && got_ext.cx == 2222 && got_ext.cy == 3333,
          "wb4 extent=%ld,%ld", (long)got_ext.cx, (long)got_ext.cy);
    CHECK(IWebBrowser2_get_Silent(wb4, &vb) == S_OK && vb == VARIANT_FALSE, "wb4 Silent");
    CHECK(IWebBrowser2_get_Offline(wb4, &vb) == S_OK && vb == VARIANT_TRUE, "wb4 Offline");

    /* IPersistStorage round-trip (Save wb1 -> Load wb4) + empty IStorage tolerance */
    CHECK(StgCreateDocfile(NULL, STGM_READWRITE | STGM_SHARE_EXCLUSIVE | STGM_CREATE | STGM_DELETEONRELEASE, 0, &stg) == S_OK && stg,
          "StgCreateDocfile wb");
    CHECK(IPersistStorage_Save(pst1, stg, FALSE) == S_OK, "wb1 PStg Save");
    CHECK(IWebBrowser2_QueryInterface(wb4, &IID_IPersistStorage, (void **)&pst4) == S_OK && pst4, "wb4 QI PStg");
    CHECK(IPersistStorage_Load(pst4, stg) == S_OK, "wb4 PStg Load");
    CHECK(IOleObject_GetExtent(ole4, DVASPECT_CONTENT, &got_ext) == S_OK && got_ext.cx == 12345 && got_ext.cy == 6789,
          "wb4 PStg extent=%ld,%ld", (long)got_ext.cx, (long)got_ext.cy);
    CHECK(IWebBrowser2_get_Silent(wb4, &vb) == S_OK && vb == VARIANT_TRUE, "wb4 PStg Silent");
    CHECK(IWebBrowser2_get_ToolBar(wb4, &tb) == S_OK && tb == 0, "wb4 PStg ToolBar=%d", tb);

    CHECK(StgCreateDocfile(NULL, STGM_READWRITE | STGM_SHARE_EXCLUSIVE | STGM_CREATE | STGM_DELETEONRELEASE, 0, &empty_stg) == S_OK && empty_stg,
          "StgCreateDocfile empty");
    CHECK(IPersistStorage_Load(pst4, empty_stg) == S_OK, "wb4 PStg Load empty storage");
    CHECK(IPersistStorage_Load(pst4, NULL) == E_INVALIDARG, "wb4 PStg Load(NULL) -> E_INVALIDARG");

    /* Truncated WBP1 stream and crafted 32-bit-overflow url_chars must fail with STG_E_READFAULT without mutating wb4 */
    {
        IStream *bad_stm = NULL;
        ULONG wr = 0;
        unsigned char trunc_blob[64];
        memset(trunc_blob, 0, sizeof trunc_blob);
        DWORD hdr[8] = { 0x0000004Cu, 9999u, 8888u, 0u, 0x57425031u, 0u, 1u, 0u };
        memcpy(trunc_blob, hdr, sizeof hdr);
        CHECK(CreateStreamOnHGlobal(NULL, TRUE, &bad_stm) == S_OK && bad_stm, "bad_stm trunc");
        CHECK(IStream_Write(bad_stm, trunc_blob, sizeof trunc_blob, &wr) == S_OK && wr == sizeof trunc_blob, "write trunc");
        CHECK(IStream_Seek(bad_stm, zero, STREAM_SEEK_SET, NULL) == S_OK, "rewind trunc");
        CHECK(IPersistStreamInit_Load(psi4, bad_stm) == STG_E_READFAULT, "wb4 truncated WBP1 -> STG_E_READFAULT");
        IStream_Release(bad_stm);

        /* Crafted 156-byte WBP1 with url_chars = 0x7FFFFFF0 (32-bit 32 + url_chars*2 wrap) */
        unsigned char ovf_blob[156];
        memset(ovf_blob, 0, sizeof ovf_blob);
        DWORD ovf_hdr[8] = { 0x0000004Cu, 7777u, 6666u, 0u, 0x57425031u, (1u << 10), 1u, 0x7FFFFFF0u };
        memcpy(ovf_blob, ovf_hdr, sizeof ovf_hdr);
        bad_stm = NULL;
        CHECK(CreateStreamOnHGlobal(NULL, TRUE, &bad_stm) == S_OK && bad_stm, "bad_stm ovf");
        CHECK(IStream_Write(bad_stm, ovf_blob, sizeof ovf_blob, &wr) == S_OK && wr == sizeof ovf_blob, "write ovf");
        CHECK(IStream_Seek(bad_stm, zero, STREAM_SEEK_SET, NULL) == S_OK, "rewind ovf");
        CHECK(IPersistStreamInit_Load(psi4, bad_stm) == STG_E_READFAULT, "wb4 url_chars overflow -> STG_E_READFAULT");
        IStream_Release(bad_stm);

        /* Verify wb4 state stayed intact after both failed loads */
        CHECK(IOleObject_GetExtent(ole4, DVASPECT_CONTENT, &got_ext) == S_OK && got_ext.cx == 12345 && got_ext.cy == 6789,
              "wb4 extent intact after bad loads=%ld,%ld", (long)got_ext.cx, (long)got_ext.cy);
        CHECK(IWebBrowser2_get_Silent(wb4, &vb) == S_OK && vb == VARIANT_TRUE, "wb4 Silent intact after bad loads");
        CHECK(IWebBrowser2_get_ToolBar(wb4, &tb) == S_OK && tb == 0, "wb4 ToolBar intact after bad loads");
    }

    IStorage_Release(empty_stg);
    IStorage_Release(stg);
    IStream_Release(stm);
    IPersistStorage_Release(pst4);
    IPersistStreamInit_Release(psi4);
    IOleObject_Release(ole4);
    IWebBrowser2_Release(wb4);
    IPersistStreamInit_Release(psi3);
    IOleObject_Release(ole3);
    IWebBrowser2_Release(wb3);
    IPersistStreamInit_Release(psi2);
    IOleObject_Release(ole2);
    IWebBrowser2_Release(wb2);
    IPersistStorage_Release(pst1);
    IPersistStreamInit_Release(psi1);
    IOleObject_Release(ole1);
    IWebBrowser2_Release(wb1);
}

/* ---- 1B. ScriptControl design-time state persistence ---- */
static void test_scriptcontrol_persist(void)
{
    IScriptControl_t *sc1 = NULL;
    HRESULT hr = CoCreateInstance(&MY_CLSID_ScriptControl, NULL, CLSCTX_INPROC_SERVER, &MY_IID_IScriptControl, (void **)&sc1);
#ifdef _WIN64
    CHECK(hr == REGDB_E_CLASSNOTREG && !sc1, "x64 ScriptControl absent (hr=%#lx)", (unsigned long)hr);
    return;
#else
    CHECK(hr == S_OK && sc1 != NULL, "i386 ScriptControl CoCreateInstance hr=%#lx", (unsigned long)hr);
    if (!sc1) return;

    IPersistStreamInit *psi1 = NULL;
    CHECK(sc1->lpVtbl->QueryInterface(sc1, &IID_IPersistStreamInit, (void **)&psi1) == S_OK && psi1, "sc1 QI PSI");
    CHECK(IPersistStreamInit_IsDirty(psi1) == S_FALSE, "sc1 initial IsDirty == S_FALSE");

    ULARGE_INTEGER sz = { .QuadPart = 999 };
    CHECK(IPersistStreamInit_GetSizeMax(psi1, &sz) == S_OK && sz.QuadPart == 20,
          "sc1 empty GetSizeMax=%llu", (unsigned long long)sz.QuadPart);

    BSTR lang_js = SysAllocString(L"JScript");
    CHECK(sc1->lpVtbl->put_Language(sc1, lang_js) == S_OK, "sc1 put_Language(JScript)");
    SysFreeString(lang_js);
    CHECK(sc1->lpVtbl->put_Timeout(sc1, 4321) == S_OK, "sc1 put_Timeout(4321)");
    CHECK(sc1->lpVtbl->put_AllowUI(sc1, VARIANT_FALSE) == S_OK, "sc1 put_AllowUI(FALSE)");
    CHECK(sc1->lpVtbl->put_UseSafeSubset(sc1, VARIANT_TRUE) == S_OK, "sc1 put_UseSafeSubset(TRUE)");
    CHECK(IPersistStreamInit_IsDirty(psi1) == S_OK, "sc1 dirty after setters");
    CHECK(IPersistStreamInit_GetSizeMax(psi1, &sz) == S_OK && sz.QuadPart == 34,
          "sc1 JScript GetSizeMax=%llu", (unsigned long long)sz.QuadPart);

    IStream *stm = NULL;
    CHECK(CreateStreamOnHGlobal(NULL, TRUE, &stm) == S_OK && stm, "CreateStreamOnHGlobal sc");
    CHECK(IPersistStreamInit_Save(psi1, stm, TRUE) == S_OK, "sc1 Save(TRUE)");
    CHECK(IPersistStreamInit_IsDirty(psi1) == S_FALSE, "sc1 clean after Save(TRUE)");

    /* Save a second ScriptControl (VBScript) back-to-back */
    IScriptControl_t *sc_vb = NULL;
    IPersistStreamInit *psi_vb = NULL;
    CHECK(CoCreateInstance(&MY_CLSID_ScriptControl, NULL, CLSCTX_INPROC_SERVER, &MY_IID_IScriptControl, (void **)&sc_vb) == S_OK && sc_vb,
          "sc_vb CoCreateInstance");
    CHECK(sc_vb->lpVtbl->QueryInterface(sc_vb, &IID_IPersistStreamInit, (void **)&psi_vb) == S_OK && psi_vb, "sc_vb QI PSI");
    BSTR lang_vb = SysAllocString(L"VBScript");
    CHECK(sc_vb->lpVtbl->put_Language(sc_vb, lang_vb) == S_OK, "sc_vb put_Language(VBScript)");
    SysFreeString(lang_vb);
    CHECK(sc_vb->lpVtbl->put_Timeout(sc_vb, -1) == S_OK, "sc_vb put_Timeout(-1)");
    CHECK(sc_vb->lpVtbl->put_AllowUI(sc_vb, VARIANT_TRUE) == S_OK, "sc_vb put_AllowUI(TRUE)");
    CHECK(sc_vb->lpVtbl->put_UseSafeSubset(sc_vb, VARIANT_FALSE) == S_OK, "sc_vb put_UseSafeSubset(FALSE)");
    CHECK(IPersistStreamInit_Save(psi_vb, stm, TRUE) == S_OK, "sc_vb Save");

    /* Load both into fresh ScriptControls and verify immediate Eval works */
    LARGE_INTEGER zero = { .QuadPart = 0 };
    CHECK(IStream_Seek(stm, zero, STREAM_SEEK_SET, NULL) == S_OK, "sc rewind");

    IScriptControl_t *sc2 = NULL, *sc3 = NULL;
    IPersistStreamInit *psi2 = NULL, *psi3 = NULL;
    CHECK(CoCreateInstance(&MY_CLSID_ScriptControl, NULL, CLSCTX_INPROC_SERVER, &MY_IID_IScriptControl, (void **)&sc2) == S_OK && sc2,
          "sc2 CoCreateInstance");
    CHECK(sc2->lpVtbl->QueryInterface(sc2, &IID_IPersistStreamInit, (void **)&psi2) == S_OK && psi2, "sc2 QI PSI");
    CHECK(IPersistStreamInit_Load(psi2, stm) == S_OK, "sc2 Load JScript");
    CHECK(IPersistStreamInit_IsDirty(psi2) == S_FALSE, "sc2 clean after Load");

    BSTR got_lang = NULL;
    LONG got_to = 0;
    VARIANT_BOOL got_ui = VARIANT_TRUE, got_safe = VARIANT_FALSE;
    CHECK(sc2->lpVtbl->get_Language(sc2, &got_lang) == S_OK && got_lang && wcscmp(got_lang, L"JScript") == 0,
          "sc2 Language=%ls", got_lang ? got_lang : L"(null)");
    if (got_lang) SysFreeString(got_lang);
    CHECK(sc2->lpVtbl->get_Timeout(sc2, &got_to) == S_OK && got_to == 4321, "sc2 Timeout=%ld", (long)got_to);
    CHECK(sc2->lpVtbl->get_AllowUI(sc2, &got_ui) == S_OK && got_ui == VARIANT_FALSE, "sc2 AllowUI=%d", (int)got_ui);
    CHECK(sc2->lpVtbl->get_UseSafeSubset(sc2, &got_safe) == S_OK && got_safe == VARIANT_TRUE, "sc2 SafeSubset=%d", (int)got_safe);

    VARIANT res;
    VariantInit(&res);
    BSTR expr = SysAllocString(L"6 * 7");
    CHECK(sc2->lpVtbl->Eval(sc2, expr, &res) == S_OK && res.vt == VT_I4 && res.lVal == 42,
          "sc2 first Eval after Load: vt=%u lVal=%ld", (unsigned)res.vt, (long)res.lVal);
    SysFreeString(expr);
    VariantClear(&res);

    CHECK(CoCreateInstance(&MY_CLSID_ScriptControl, NULL, CLSCTX_INPROC_SERVER, &MY_IID_IScriptControl, (void **)&sc3) == S_OK && sc3,
          "sc3 CoCreateInstance");
    CHECK(sc3->lpVtbl->QueryInterface(sc3, &IID_IPersistStreamInit, (void **)&psi3) == S_OK && psi3, "sc3 QI PSI");
    CHECK(IPersistStreamInit_Load(psi3, stm) == S_OK, "sc3 Load VBScript");
    got_lang = NULL;
    CHECK(sc3->lpVtbl->get_Language(sc3, &got_lang) == S_OK && got_lang && wcscmp(got_lang, L"VBScript") == 0,
          "sc3 Language=%ls", got_lang ? got_lang : L"(null)");
    if (got_lang) SysFreeString(got_lang);
    CHECK(sc3->lpVtbl->get_Timeout(sc3, &got_to) == S_OK && got_to == -1, "sc3 Timeout=%ld", (long)got_to);
    CHECK(sc3->lpVtbl->get_AllowUI(sc3, &got_ui) == S_OK && got_ui == VARIANT_TRUE, "sc3 AllowUI=%d", (int)got_ui);
    CHECK(sc3->lpVtbl->get_UseSafeSubset(sc3, &got_safe) == S_OK && got_safe == VARIANT_FALSE, "sc3 SafeSubset=%d", (int)got_safe);
    VariantInit(&res);
    expr = SysAllocString(L"10 + 32");
    CHECK(sc3->lpVtbl->Eval(sc3, expr, &res) == S_OK && (res.vt == VT_I2 || res.vt == VT_I4) &&
          (res.vt == VT_I2 ? res.iVal : res.lVal) == 42,
          "sc3 VBScript Eval after Load: vt=%u", (unsigned)res.vt);
    SysFreeString(expr);
    VariantClear(&res);

    /* Truncated/EOF stream fails with STG_E_READFAULT without clobbering state */
    CHECK(IPersistStreamInit_Load(psi2, stm) == STG_E_READFAULT, "sc2 Load at EOF -> STG_E_READFAULT");
    CHECK(IPersistStreamInit_Load(psi2, NULL) == E_INVALIDARG, "sc2 Load(NULL) -> E_INVALIDARG");
    CHECK(IPersistStreamInit_Save(psi2, NULL, FALSE) == E_INVALIDARG, "sc2 Save(NULL) -> E_INVALIDARG");

    /* Verify sc2 state survived EOF Load, and also rolls back cleanly on unknown Language Load */
    {
        static const WCHAR bad_lang[] = L"NoSuchScriptLang.1440";
        const DWORD bad_len = (DWORD)(sizeof(bad_lang) / sizeof(WCHAR) - 1);
        DWORD hdr[5] = { 0x54534353u, 1u, 9999u, 1u, bad_len };
        IStream *bad_sc = NULL;
        ULONG wr = 0;
        CHECK(CreateStreamOnHGlobal(NULL, TRUE, &bad_sc) == S_OK && bad_sc, "bad_sc stream");
        CHECK(IStream_Write(bad_sc, hdr, sizeof hdr, &wr) == S_OK && wr == sizeof hdr, "bad_sc write hdr");
        CHECK(IStream_Write(bad_sc, bad_lang, bad_len * sizeof(WCHAR), &wr) == S_OK, "bad_sc write lang");
        CHECK(IStream_Seek(bad_sc, zero, STREAM_SEEK_SET, NULL) == S_OK, "bad_sc rewind");
        CHECK(FAILED(IPersistStreamInit_Load(psi2, bad_sc)), "sc2 unknown Language Load fails");
        IStream_Release(bad_sc);

        got_lang = NULL;
        CHECK(sc2->lpVtbl->get_Language(sc2, &got_lang) == S_OK && got_lang && wcscmp(got_lang, L"JScript") == 0,
              "sc2 Language preserved after failed Loads=%ls", got_lang ? got_lang : L"(null)");
        if (got_lang) SysFreeString(got_lang);
        CHECK(sc2->lpVtbl->get_Timeout(sc2, &got_to) == S_OK && got_to == 4321, "sc2 Timeout preserved=%ld", (long)got_to);
        CHECK(sc2->lpVtbl->get_AllowUI(sc2, &got_ui) == S_OK && got_ui == VARIANT_FALSE, "sc2 AllowUI preserved=%d", (int)got_ui);
        CHECK(sc2->lpVtbl->get_UseSafeSubset(sc2, &got_safe) == S_OK && got_safe == VARIANT_TRUE, "sc2 SafeSubset preserved=%d", (int)got_safe);
    }

    /* InitNew resets design-time state to defaults */
    CHECK(IPersistStreamInit_InitNew(psi2) == S_OK, "sc2 InitNew");
    got_lang = (BSTR)(ULONG_PTR)1;
    CHECK(sc2->lpVtbl->get_Language(sc2, &got_lang) == S_OK && got_lang == NULL, "sc2 InitNew clears Language");
    CHECK(sc2->lpVtbl->get_Timeout(sc2, &got_to) == S_OK && got_to == 10000, "sc2 InitNew Timeout=%ld", (long)got_to);
    CHECK(sc2->lpVtbl->get_AllowUI(sc2, &got_ui) == S_OK && got_ui == VARIANT_TRUE, "sc2 InitNew AllowUI");
    CHECK(sc2->lpVtbl->get_UseSafeSubset(sc2, &got_safe) == S_OK && got_safe == VARIANT_FALSE, "sc2 InitNew SafeSubset");
    CHECK(IPersistStreamInit_IsDirty(psi2) == S_FALSE, "sc2 InitNew clean");

    IPersistStreamInit_Release(psi3);
    sc3->lpVtbl->Release(sc3);
    IPersistStreamInit_Release(psi2);
    sc2->lpVtbl->Release(sc2);
    IPersistStreamInit_Release(psi_vb);
    sc_vb->lpVtbl->Release(sc_vb);
    IStream_Release(stm);
    IPersistStreamInit_Release(psi1);
    sc1->lpVtbl->Release(sc1);
#endif
}

/* ---- 2. log-cap: per-thread WSASend trace budget ---- */
struct wsasend_arg {
    int count;
    int payload_len;
    unsigned short port;
};

static DWORD WINAPI wsasend_worker(LPVOID p)
{
    const struct wsasend_arg *a = (const struct wsasend_arg *)p;
    SOCKET s = WSASocketA(AF_INET, SOCK_DGRAM, IPPROTO_UDP, NULL, 0, WSA_FLAG_OVERLAPPED);
    if (s == INVALID_SOCKET) return 1;
    struct sockaddr_in dst;
    memset(&dst, 0, sizeof dst);
    dst.sin_family = AF_INET;
    dst.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    dst.sin_port = a->port;
    if (connect(s, (struct sockaddr *)&dst, sizeof dst) != 0) {
        closesocket(s);
        return 2;
    }
    char buf[128];
    memset(buf, 'A', sizeof buf);
    WSABUF wb = { (ULONG)a->payload_len, buf };
    for (int i = 0; i < a->count; i++) {
        DWORD sent = 0;
        if (WSASend(s, &wb, 1, &sent, 0, NULL, NULL) != 0) {
            closesocket(s);
            return 3;
        }
    }
    closesocket(s);
    return 0;
}

static int run_wsasend_child(void)
{
    WSADATA wd;
    if (WSAStartup(MAKEWORD(2, 2), &wd) != 0) return 10;
    SOCKET rx = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (rx == INVALID_SOCKET) return 11;
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(rx, (struct sockaddr *)&sa, sizeof sa) != 0) return 12;
    int slen = sizeof sa;
    if (getsockname(rx, (struct sockaddr *)&sa, &slen) != 0) return 13;

    struct wsasend_arg a1 = { 230, 11, sa.sin_port };
    HANDLE t1 = CreateThread(NULL, 0, wsasend_worker, &a1, 0, NULL);
    if (!t1) return 14;
    WaitForSingleObject(t1, 15000);
    DWORD rc1 = 99;
    GetExitCodeThread(t1, &rc1);
    CloseHandle(t1);
    if (rc1 != 0) return 20 + (int)rc1;

    struct wsasend_arg a2 = { 3, 77, sa.sin_port };
    HANDLE t2 = CreateThread(NULL, 0, wsasend_worker, &a2, 0, NULL);
    if (!t2) return 15;
    WaitForSingleObject(t2, 15000);
    DWORD rc2 = 99;
    GetExitCodeThread(t2, &rc2);
    CloseHandle(t2);
    closesocket(rx);
    WSACleanup();
    if (rc2 != 0) return 30 + (int)rc2;
    printf("WSASEND_CHILD OK\n");
    fflush(stdout);
    return 0;
}

static int count_substr(const char *hay, const char *needle)
{
    int n = 0;
    size_t nl = strlen(needle);
    for (const char *p = hay; (p = strstr(p, needle)) != NULL; p += nl) n++;
    return n;
}

static void test_logcap_per_thread(void)
{
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    HANDLE rd = NULL, wr = NULL;
    CHECK(CreatePipe(&rd, &wr, &sa, 0), "CreatePipe");
    if (!rd || !wr) return;
    SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0);

    char exe[MAX_PATH], cmd[MAX_PATH + 64];
    GetModuleFileNameA(NULL, exe, sizeof exe);
    snprintf(cmd, sizeof cmd, "\"%s\" --wsasend-child", exe);

    STARTUPINFOA si;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdOutput = wr;
    si.hStdError = wr;
    si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);

    PROCESS_INFORMATION pi;
    memset(&pi, 0, sizeof pi);
    BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi);
    CloseHandle(wr);
    CHECK(ok, "CreateProcessA wsasend-child");
    if (!ok) { CloseHandle(rd); return; }

    static char logbuf[262144];
    size_t pos = 0;
    char tmp[4096];
    DWORD got = 0;
    while (ReadFile(rd, tmp, sizeof tmp, &got, NULL) && got > 0) {
        if (pos + 1 < sizeof logbuf) {
            size_t take = sizeof logbuf - 1 - pos;
            if (got < take) take = got;
            memcpy(logbuf + pos, tmp, take);
            pos += take;
        }
    }
    logbuf[pos] = '\0';
    CloseHandle(rd);

    WaitForSingleObject(pi.hProcess, 15000);
    DWORD ec = 0xFFFFFFFFu;
    GetExitCodeProcess(pi.hProcess, &ec);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);

    CHECK(ec == 0, "wsasend-child exit=%lu", (unsigned long)ec);
    CHECK(strstr(logbuf, "WSASEND_CHILD OK") != NULL, "wsasend-child marker");
    int t1_lines = count_substr(logbuf, "1 bufs 11 bytes");
    int t2_lines = count_substr(logbuf, "1 bufs 77 bytes");
    CHECK(t1_lines == 200, "thread 1 WSASend lines=%d (expected 200)", t1_lines);
    CHECK(strstr(logbuf, "WSASend: further lines are not logged") != NULL, "thread 1 hit WSASend cap notice");
    CHECK(t2_lines == 3, "late thread 2 WSASend lines=%d (expected 3, not hidden by thread 1 cap)", t2_lines);
}

/* ---- 3. EN-2: RtlCreateEnvironment(TRUE) & RtlSetEnvironmentVariable ---- */
typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } USTR;
static USTR mk_ustr(const WCHAR *s)
{
    USHORT b = (USHORT)(wcslen(s) * sizeof(WCHAR));
    USTR u = { b, (USHORT)(b + sizeof(WCHAR)), (WCHAR *)s };
    return u;
}

static WCHAR *volatile *peb_env_slot(void)
{
#ifdef _WIN64
    BYTE *peb = (BYTE *)__readgsqword(0x60);
    return (WCHAR *volatile *)(*(BYTE **)(peb + 0x20) + 0x80);
#else
    BYTE *peb = (BYTE *)__readfsdword(0x30);
    return (WCHAR *volatile *)(*(BYTE **)(peb + 0x10) + 0x48);
#endif
}

static jmp_buf g_jb;
static volatile DWORD g_veh_tid;
static volatile DWORD g_raised;
static LONG CALLBACK env_veh(EXCEPTION_POINTERS *ep)
{
    if (GetCurrentThreadId() != g_veh_tid) return EXCEPTION_CONTINUE_SEARCH;
    g_raised = ep->ExceptionRecord->ExceptionCode;
    longjmp(g_jb, 1);
}
#define CATCH_EXC(expr) (g_raised = 0, g_veh_tid = GetCurrentThreadId(), \
    (setjmp(g_jb) == 0 ? ((void)(expr), g_veh_tid = 0, 0u) : (g_veh_tid = 0, g_raised)))

static void fmt_block(const WCHAR *b, char *out, size_t cap)
{
    size_t pos = 0;
    for (; *b && pos + 2 < cap; b += wcslen(b) + 1) {
        for (const WCHAR *q = b; *q && pos + 2 < cap; q++) out[pos++] = (char)*q;
        out[pos++] = ';';
    }
    out[pos] = '\0';
}

static void test_rtl_env_en2(void)
{
    HMODULE nt = GetModuleHandleA("ntdll");
    NTSTATUS (WINAPI *pCreate)(BOOLEAN, WCHAR **) = (void *)GetProcAddress(nt, "RtlCreateEnvironment");
    NTSTATUS (WINAPI *pDestroy)(WCHAR *) = (void *)GetProcAddress(nt, "RtlDestroyEnvironment");
    NTSTATUS (WINAPI *pSet)(WCHAR **, const USTR *, const USTR *) = (void *)GetProcAddress(nt, "RtlSetEnvironmentVariable");
    NTSTATUS (WINAPI *pQuery)(const WCHAR *, const WCHAR *, SIZE_T, WCHAR *, SIZE_T, SIZE_T *) = (void *)GetProcAddress(nt, "RtlQueryEnvironmentVariable");
    NTSTATUS (WINAPI *pExpand)(const WCHAR *, const WCHAR *, SIZE_T, WCHAR *, SIZE_T, SIZE_T *) = (void *)GetProcAddress(nt, "RtlExpandEnvironmentStrings");
    CHECK(pCreate && pDestroy && pSet && pQuery && pExpand, "ntdll env exports");
    if (!pCreate || !pDestroy || !pSet || !pQuery || !pExpand) return;

    /* Duplicate handling & sorted insertion in RtlSetEnvironmentVariable */
    static const WCHAR dup_init[] = L"A=1\0Dup=first\0B=2\0DUP=second\0";
    USTR u_dup = mk_ustr(L"dup"), u_mid = mk_ustr(L"AA"), u_val = mk_ustr(L"new");
    char shown[256];

    WCHAR *blk = (WCHAR *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, 512);
    memcpy(blk, dup_init, sizeof dup_init);
    CHECK(pSet(&blk, &u_dup, &u_val) == 0, "RtlSetEnv replace first dup");
    fmt_block(blk, shown, sizeof shown);
    CHECK(strcmp(shown, "A=1;Dup=new;B=2;DUP=second;") == 0, "replace dup got=%s", shown);
    CHECK(pSet(&blk, &u_dup, NULL) == 0, "RtlSetEnv delete first dup");
    fmt_block(blk, shown, sizeof shown);
    CHECK(strcmp(shown, "A=1;B=2;DUP=second;") == 0, "delete first dup got=%s", shown);
    CHECK(pSet(&blk, &u_mid, &u_val) == 0, "RtlSetEnv sorted insert");
    fmt_block(blk, shown, sizeof shown);
    CHECK(strcmp(shown, "A=1;AA=new;B=2;DUP=second;") == 0, "sorted insert got=%s", shown);
    CHECK(pDestroy(blk) == 0, "RtlDestroyEnvironment");

    /* Unreadable environment block behavior */
    BYTE *pages = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    DWORD oldp = 0;
    CHECK(pages && VirtualProtect(pages + 4096, 4096, PAGE_NOACCESS, &oldp), "VirtualProtect NOACCESS");
    if (!pages) return;
    WCHAR *bad = (WCHAR *)(pages + 4096) - 4;
    memcpy(bad, L"A=1", 8);

    void *veh = AddVectoredExceptionHandler(1, env_veh);
    WCHAR *envp = bad;
    DWORD exc = CATCH_EXC(pSet(&envp, &u_mid, &u_val));
    CHECK(exc == 0xC0000005u && envp == bad, "RtlSetEnv(bad) raised %#lx", (unsigned long)exc);

    WCHAR qbuf[32];
    SIZE_T rlen = 0;
    CHECK(pQuery(bad, L"A", 1, qbuf, 32, &rlen) == (NTSTATUS)0xC0000005, "RtlQueryEnv(bad) -> AV status");
    NTSTATUS est = pExpand(bad, L"%A%", 3, qbuf, 32, &rlen);
    CHECK(est == 0 && rlen == 4 && wcscmp(qbuf, L"%A%") == 0, "RtlExpandEnv(bad) keeps text st=%#lx", (unsigned long)est);

    /* RtlCreateEnvironment(TRUE) with unreadable PEB env raises 0xC0000005; FALSE succeeds */
    WCHAR *volatile *slot = peb_env_slot();
    WCHAR *saved_peb_env = *slot;
    WCHAR *created = (WCHAR *)(ULONG_PTR)0x1234;
    *slot = bad;
    exc = CATCH_EXC(pCreate(TRUE, &created));
    *slot = saved_peb_env;
    CHECK(exc == 0xC0000005u && created == (WCHAR *)(ULONG_PTR)0x1234,
          "RtlCreateEnvironment(TRUE) on unreadable PEB env raised %#lx", (unsigned long)exc);

    *slot = bad;
    WCHAR *empty_env = NULL;
    NTSTATUS cst = pCreate(FALSE, &empty_env);
    *slot = saved_peb_env;
    CHECK(cst == 0 && empty_env != NULL && empty_env[0] == 0 && empty_env[1] == 0,
          "RtlCreateEnvironment(FALSE) succeeds while PEB env unreadable st=%#lx", (unsigned long)cst);
    if (empty_env) pDestroy(empty_env);

    /* Normal RtlCreateEnvironment(TRUE) inherits live PEB variable */
    CHECK(SetEnvironmentVariableW(L"TT_EN2_LIVE", L"ok1440"), "SetEnvironmentVariableW");
    WCHAR *inh = NULL;
    CHECK(pCreate(TRUE, &inh) == 0 && inh != NULL, "RtlCreateEnvironment(TRUE) normal");
    if (inh) {
        CHECK(pQuery(inh, L"TT_EN2_LIVE", 11, qbuf, 32, &rlen) == 0 && wcscmp(qbuf, L"ok1440") == 0,
              "inherited env has TT_EN2_LIVE");
        pDestroy(inh);
    }
    SetEnvironmentVariableW(L"TT_EN2_LIVE", NULL);

    RemoveVectoredExceptionHandler(veh);
    VirtualFree(pages, 0, MEM_RELEASE);
}

int main(int argc, char **argv)
{
    if (argc >= 2 && strcmp(argv[1], "--wsasend-child") == 0)
        return run_wsasend_child();

    if (argc >= 2 && strcmp(argv[1], "--logcap-check") == 0) {
        test_logcap_per_thread();
        if (g_fail) {
            printf("TEST_P3_SM_LOGCAP_ENV_1440 LOGCAP FAILED (%d failures)\n", g_fail);
            return 1;
        }
        printf("TEST_P3_SM_LOGCAP_ENV_1440 LOGCAP OK\n");
        return 0;
    }

    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=%#lx", (unsigned long)hr);

    test_webbrowser_persist();
    test_scriptcontrol_persist();
    test_rtl_env_en2();

    CoUninitialize();

    if (g_fail) {
        printf("TEST_P3_SM_LOGCAP_ENV_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_P3_SM_LOGCAP_ENV_1440 OK\n");
    return 0;
}
