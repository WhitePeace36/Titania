/*
 * Regression test for Bug Hunt 33 P1 Push-287-Unblocked Wave C:
 *   - H33-SC-01 & H33-CONT-13 (mshtml_dom.cpp): 2,000-element DomElemCollection
 *     linear iteration (get_all, getElementsByTagName, getElementsByClassName) +
 *     live cache invalidation on DOM append, remove, and attribute change +
 *     padded g_dom_tree_bind_mu.
 *   - H33-AV-02 & H33-AV-03 (mf_ext.cpp): MFCreateMemoryStream NULL/PAGE_READONLY
 *     probes and data round-trip; SocketByteStream::IsEndOfStream NULL/PAGE_READONLY
 *     and valid off-lock writeback.
 *   - H33-AV-05 (rstrtmgr.cpp): RmShutdown / RmRestart SEH unwind from progress
 *     callback with boxed state (no leaked session refs / stuck locks).
 *   - H33-PERF-13 (dsound_ds.cpp, audio_keep.h): IDirectSound3DBuffer &
 *     IDirectSound3DListener getter/setter round-trip + NULL/PAGE_READONLY probes.
 *   - H33-SC-07 (dshow_classes.cpp): IFilterMapper2 RegisterFilter / UnregisterFilter
 *     single-pass compaction.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <initguid.h>
#include <mshtml.h>
#include <mmsystem.h>
#include <dsound.h>
#include <strmif.h>
#include <mfapi.h>
#include <mfobjects.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0;
static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        g_fails++; \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
    } \
} while (0)

static const GUID kCLSID_HTMLDocument = { 0x25336920, 0x03F9, 0x11CF, { 0x8F,0xD0,0x00,0xAA,0x00,0x68,0x6F,0x13 } };
static const GUID kIID_IHTMLElement6  = { 0x305106F8, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
static const GUID kCLSID_FilterMapper2 = { 0xcda42200, 0xbd88, 0x11d0, { 0xbd,0x4e,0x00,0xa0,0xc9,0x11,0xce,0x86 } };
static const GUID kIID_IFilterMapper2  = { 0xb79bb0b0, 0x33c1, 0x11d1, { 0xab,0xe1,0x00,0xa0,0xc9,0x05,0xf3,0x75 } };
static const GUID kCLSID_LegacyAmCat   = { 0x083863f1, 0x70de, 0x11d0, { 0xbd,0x40,0x00,0xa0,0xc9,0x11,0xce,0x86 } };

/* ================================================================== Dual-arch SEH helper */
struct seh_node {
    volatile DWORD code;
    volatile LONG asked;
};
#ifdef __x86_64__
int seh_run(void (*fn)(void *), void *arg, struct seh_node *n);
extern char seh_run_land[];
__asm__(
    ".text\n.globl seh_run\n.def seh_run; .scl 2; .type 32; .endef\n.seh_proc seh_run\nseh_run:\n"
    "\tsubq $56, %rsp\n\t.seh_stackalloc 56\n\t.seh_endprologue\n\t.seh_handler seh_run_handler, @except, @unwind\n"
    "\tmovq %r8, 32(%rsp)\n\tmovq %rcx, %rax\n\tmovq %rdx, %rcx\n\tcall *%rax\n\txorl %eax, %eax\n"
    ".globl seh_run_land\nseh_run_land:\n\taddq $56, %rsp\n\tretq\n.seh_endproc\n");
__attribute__((used)) EXCEPTION_DISPOSITION seh_run_handler(
    EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
{
    struct seh_node *n = *(struct seh_node **)((char *)frame + 32);
    if (r->ExceptionFlags & 0x66) return ExceptionContinueSearch;
    InterlockedIncrement(&n->asked);
    n->code = r->ExceptionCode;
    RtlUnwindEx(frame, seh_run_land, r, (void *)1, c, d->HistoryTable);
    return ExceptionContinueSearch;
}
#else
struct seh_frame { struct seh_frame *prev; void *handler; struct seh_node *n; jmp_buf jb; };
static EXCEPTION_DISPOSITION __cdecl seh_run_handler(
    EXCEPTION_RECORD *r, struct seh_frame *f, CONTEXT *c, void *d)
{
    (void)c; (void)d;
    if (r->ExceptionFlags & 6) return ExceptionContinueSearch;
    InterlockedIncrement(&f->n->asked);
    f->n->code = r->ExceptionCode;
    RtlUnwind(f, NULL, r, 0);
    longjmp(f->jb, 1);
}
static __attribute__((noinline)) int seh_run(void (*fn)(void *), void *arg, struct seh_node *n)
{
    volatile int caught = 0;
    volatile struct seh_frame f;
    f.prev = (struct seh_frame *)__readfsdword(0);
    f.handler = seh_run_handler;
    f.n = n;
    __writefsdword(0, (DWORD)&f);
    if (!setjmp(*(jmp_buf *)&f.jb)) fn(arg); else caught = 1;
    __writefsdword(0, (DWORD)f.prev);
    return caught;
}
#endif

/* ================================================================== 1. mshtml_dom H33-SC-01 */
typedef HRESULT (WINAPI *pfn_getElementsByClassName)(void *self, BSTR cls, IHTMLElementCollection **pel);

static IHTMLDocument2 *load_html_doc(const char *utf8)
{
    IHTMLDocument2 *doc = NULL;
    IPersistStreamInit *psi = NULL;
    HGLOBAL hg = NULL;
    IStream *stm = NULL;
    size_t len = strlen(utf8);

    if (FAILED(CoCreateInstance(&kCLSID_HTMLDocument, NULL, CLSCTX_INPROC_SERVER,
                                &IID_IHTMLDocument2, (void **)&doc)) || !doc)
        return NULL;
    if (FAILED(IHTMLDocument2_QueryInterface(doc, &IID_IPersistStreamInit, (void **)&psi))) {
        IHTMLDocument2_Release(doc);
        return NULL;
    }
    hg = GlobalAlloc(GMEM_MOVEABLE, len ? len : 1);
    if (hg) {
        void *p = GlobalLock(hg);
        if (p && len) memcpy(p, utf8, len);
        GlobalUnlock(hg);
        if (SUCCEEDED(CreateStreamOnHGlobal(hg, TRUE, &stm)) && stm) {
            IPersistStreamInit_Load(psi, stm);
            IStream_Release(stm);
        } else {
            GlobalFree(hg);
        }
    }
    IPersistStreamInit_Release(psi);
    return doc;
}

static void test_mshtml_dom_collection(void)
{
    const int N = 2000;
    size_t cap = (size_t)N * 64 + 256;
    char *html = (char *)malloc(cap);
    CHECK(html != NULL, "alloc html");
    if (!html) return;
    size_t off = (size_t)snprintf(html, cap, "<!DOCTYPE html><html><body>");
    for (int i = 0; i < N; i++) {
        off += (size_t)snprintf(html + off, cap - off,
                                "<div id=\"d%d\" class=\"alpha beta\">x</div>", i);
    }
    snprintf(html + off, cap - off, "</body></html>");

    IHTMLDocument2 *doc = load_html_doc(html);
    free(html);
    CHECK(doc != NULL, "load 2000-element HTML document");
    if (!doc) return;

    IHTMLDocument3 *doc3 = NULL;
    IHTMLElement *body = NULL;
    CHECK(SUCCEEDED(IHTMLDocument2_QueryInterface(doc, &IID_IHTMLDocument3, (void **)&doc3)) && doc3, "QI IHTMLDocument3");
    CHECK(SUCCEEDED(IHTMLDocument2_get_body(doc, &body)) && body, "get_body");

    IHTMLElementCollection *all_col = NULL, *tag_col = NULL, *cls_col = NULL;
    CHECK(SUCCEEDED(IHTMLDocument2_get_all(doc, &all_col)) && all_col, "get_all");
    if (doc3) {
        BSTR bdiv = SysAllocString(L"div");
        CHECK(SUCCEEDED(IHTMLDocument3_getElementsByTagName(doc3, bdiv, &tag_col)) && tag_col, "getElementsByTagName(div)");
        SysFreeString(bdiv);
    }
    if (body) {
        void *el6 = NULL;
        if (SUCCEEDED(IHTMLElement_QueryInterface(body, &kIID_IHTMLElement6, &el6)) && el6) {
            void **vt = *(void ***)el6;
            pfn_getElementsByClassName fn_cls = (pfn_getElementsByClassName)vt[23];
            BSTR bcls = SysAllocString(L"alpha beta");
            CHECK(SUCCEEDED(fn_cls(el6, bcls, &cls_col)) && cls_col, "getElementsByClassName(alpha beta)");
            SysFreeString(bcls);
            IUnknown_Release((IUnknown *)el6);
        }
    }

    /* Linear iteration over 2,000 elements via cached DomElemCollection */
    if (tag_col && cls_col) {
        DWORD t0 = GetTickCount();
        LONG tlen = 0, clen = 0;
        CHECK(SUCCEEDED(IHTMLElementCollection_get_length(tag_col, &tlen)) && tlen == N,
              "tag_col length == %d (got %ld)", N, (long)tlen);
        CHECK(SUCCEEDED(IHTMLElementCollection_get_length(cls_col, &clen)) && clen == N,
              "cls_col length == %d (got %ld)", N, (long)clen);

        VARIANT vempty;
        VariantInit(&vempty);
        int matched = 0;
        for (LONG i = 0; i < clen; i++) {
            VARIANT vidx;
            VariantInit(&vidx);
            vidx.vt = VT_I4;
            vidx.lVal = i;
            IDispatch *disp = NULL;
            HRESULT hr = IHTMLElementCollection_item(cls_col, vidx, vempty, &disp);
            if (SUCCEEDED(hr) && disp) {
                if (i == 0 || i == 999 || i == N - 1) {
                    IHTMLElement *el = NULL;
                    if (SUCCEEDED(IDispatch_QueryInterface(disp, &IID_IHTMLElement, (void **)&el)) && el) {
                        BSTR id = NULL;
                        if (SUCCEEDED(IHTMLElement_get_id(el, &id)) && id) {
                            WCHAR want[32];
                            swprintf(want, 32, L"d%ld", (long)i);
                            if (wcscmp(id, want) == 0) matched++;
                            SysFreeString(id);
                        }
                        IHTMLElement_Release(el);
                    }
                }
                IDispatch_Release(disp);
            }
        }
        DWORD elapsed = GetTickCount() - t0;
        CHECK(matched == 3, "spot-checked IDs matched=%d (want 3)", matched);
        CHECK(elapsed < 4000, "2000-elem cached iteration fast (%lu ms)", (unsigned long)elapsed);

        /* Live cache invalidation 1: DOM append */
        IHTMLElement *new_el = NULL;
        BSTR bdiv = SysAllocString(L"div");
        CHECK(SUCCEEDED(IHTMLDocument2_createElement(doc, bdiv, &new_el)) && new_el, "createElement(div)");
        SysFreeString(bdiv);
        if (new_el && body) {
            BSTR bclass = SysAllocString(L"class");
            BSTR bval = SysAllocString(L"alpha beta");
            VARIANT vv;
            VariantInit(&vv);
            vv.vt = VT_BSTR;
            vv.bstrVal = bval;
            CHECK(SUCCEEDED(IHTMLElement_setAttribute(new_el, bclass, vv, 0)), "setAttribute(class)");
            SysFreeString(bclass);
            SysFreeString(bval);

            IHTMLDOMNode *body_node = NULL, *new_node = NULL, *appended = NULL;
            CHECK(SUCCEEDED(IHTMLElement_QueryInterface(body, &IID_IHTMLDOMNode, (void **)&body_node)), "QI body DOMNode");
            CHECK(SUCCEEDED(IHTMLElement_QueryInterface(new_el, &IID_IHTMLDOMNode, (void **)&new_node)), "QI new_el DOMNode");
            if (body_node && new_node) {
                CHECK(SUCCEEDED(IHTMLDOMNode_appendChild(body_node, new_node, &appended)), "appendChild");
                if (appended) IHTMLDOMNode_Release(appended);

                LONG len_after_append = 0;
                CHECK(SUCCEEDED(IHTMLElementCollection_get_length(tag_col, &len_after_append)) && len_after_append == N + 1,
                      "tag_col invalidated on append (%ld != %d)", (long)len_after_append, N + 1);
                CHECK(SUCCEEDED(IHTMLElementCollection_get_length(cls_col, &len_after_append)) && len_after_append == N + 1,
                      "cls_col invalidated on append (%ld != %d)", (long)len_after_append, N + 1);

                /* Live cache invalidation 2: attribute change (class -> other) */
                BSTR bclass2 = SysAllocString(L"class");
                BSTR bother = SysAllocString(L"other");
                VARIANT vo;
                VariantInit(&vo);
                vo.vt = VT_BSTR;
                vo.bstrVal = bother;
                CHECK(SUCCEEDED(IHTMLElement_setAttribute(new_el, bclass2, vo, 0)), "setAttribute(class=other)");
                SysFreeString(bclass2);
                SysFreeString(bother);

                LONG len_after_attr = 0;
                CHECK(SUCCEEDED(IHTMLElementCollection_get_length(cls_col, &len_after_attr)) && len_after_attr == N,
                      "cls_col invalidated on attr change (%ld != %d)", (long)len_after_attr, N);
                CHECK(SUCCEEDED(IHTMLElementCollection_get_length(tag_col, &len_after_attr)) && len_after_attr == N + 1,
                      "tag_col unchanged by class attr (%ld != %d)", (long)len_after_attr, N + 1);

                /* Live cache invalidation 3: DOM remove */
                IHTMLDOMNode *removed = NULL;
                CHECK(SUCCEEDED(IHTMLDOMNode_removeChild(body_node, new_node, &removed)), "removeChild");
                if (removed) IHTMLDOMNode_Release(removed);

                LONG len_after_rem = 0;
                CHECK(SUCCEEDED(IHTMLElementCollection_get_length(tag_col, &len_after_rem)) && len_after_rem == N,
                      "tag_col invalidated on remove (%ld != %d)", (long)len_after_rem, N);
            }
            if (new_node) IHTMLDOMNode_Release(new_node);
            if (body_node) IHTMLDOMNode_Release(body_node);
            IHTMLElement_Release(new_el);
        }
    }

    if (cls_col) IHTMLElementCollection_Release(cls_col);
    if (tag_col) IHTMLElementCollection_Release(tag_col);
    if (all_col) IHTMLElementCollection_Release(all_col);
    if (body) IHTMLElement_Release(body);
    if (doc3) IHTMLDocument3_Release(doc3);
    IHTMLDocument2_Release(doc);
}

/* ================================================================== 2. mf_ext H33-AV-02 & H33-AV-03 */
typedef HRESULT (WINAPI *pfn_MFStartup)(ULONG, DWORD);
typedef HRESULT (WINAPI *pfn_MFShutdown)(void);
typedef HRESULT (WINAPI *pfn_MFCreateMemoryStream)(const BYTE *, DWORD, DWORD, IStream **);
typedef HRESULT (WINAPI *pfn_MFWrapSocket)(void *, void *, void *, void *, void *, void *, void **);

static void test_mf_ext_probes(void)
{
    HMODULE hmf = LoadLibraryA("mfplat.dll");
    CHECK(hmf != NULL, "LoadLibrary(mfplat.dll)");
    if (!hmf) return;

    pfn_MFStartup fn_start = (pfn_MFStartup)GetProcAddress(hmf, "MFStartup");
    pfn_MFShutdown fn_stop = (pfn_MFShutdown)GetProcAddress(hmf, "MFShutdown");
    pfn_MFCreateMemoryStream fn_memstm = (pfn_MFCreateMemoryStream)GetProcAddress(hmf, "MFCreateMemoryStream");
    pfn_MFWrapSocket fn_wrap = (pfn_MFWrapSocket)GetProcAddress(hmf, "MFWrapSocket");

    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(ro_page != NULL, "VirtualAlloc ro_page");
    if (ro_page) {
        memcpy(ro_page, "HELLO_MF_STREAM", 15);
        DWORD old_prot = 0;
        VirtualProtect(ro_page, 4096, PAGE_READONLY, &old_prot);
    }

    /* H33-AV-02: MFCreateMemoryStream probes & local-pointer writeback */
    if (fn_memstm && ro_page) {
        CHECK(fn_memstm((const BYTE *)ro_page, 15, 0, NULL) == E_POINTER, "MFCreateMemoryStream NULL out");
        CHECK(fn_memstm((const BYTE *)ro_page, 15, 0, (IStream **)ro_page) == E_INVALIDARG,
              "MFCreateMemoryStream RO out");
        IStream *stm = NULL;
        CHECK(fn_memstm(NULL, 15, 0, &stm) == E_INVALIDARG && stm == NULL, "MFCreateMemoryStream NULL data cb>0");
        HRESULT hr = fn_memstm((const BYTE *)ro_page, 15, 0, &stm);
        CHECK(hr == S_OK && stm != NULL, "MFCreateMemoryStream valid RO input (hr=0x%08lx)", (unsigned long)hr);
        if (stm) {
            char buf[32] = {};
            ULONG got = 0;
            CHECK(SUCCEEDED(IStream_Read(stm, buf, 15, &got)) && got == 15 && memcmp(buf, "HELLO_MF_STREAM", 15) == 0,
                  "MFCreateMemoryStream round-trip (got=%lu)", (unsigned long)got);
            IStream_Release(stm);
        }
    }

    /* H33-AV-03: SocketByteStream::IsEndOfStream off-lock writeback + NULL/RO probes */
    if (fn_start && fn_stop && fn_wrap && ro_page) {
        WSADATA wsa;
        WSAStartup(MAKEWORD(2, 2), &wsa);
        if (SUCCEEDED(fn_start(MF_VERSION, 0))) {
            SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
            if (s != INVALID_SOCKET) {
                IMFByteStream *bs = NULL;
                HRESULT hr = fn_wrap((void *)(uintptr_t)s, NULL, NULL, NULL, NULL, NULL, (void **)&bs);
                CHECK(hr == S_OK && bs != NULL, "MFWrapSocket valid (hr=0x%08lx)", (unsigned long)hr);
                if (bs) {
                    BOOL eos = TRUE;
                    CHECK(IMFByteStream_IsEndOfStream(bs, NULL) == E_POINTER, "SocketByteStream::IsEndOfStream NULL");
                    CHECK(IMFByteStream_IsEndOfStream(bs, (BOOL *)ro_page) == E_POINTER, "SocketByteStream::IsEndOfStream RO");
                    CHECK(IMFByteStream_IsEndOfStream(bs, &eos) == S_OK && eos == FALSE,
                          "SocketByteStream::IsEndOfStream valid (eos=%d)", (int)eos);
                    IMFByteStream_Close(bs);
                    CHECK(IMFByteStream_IsEndOfStream(bs, &eos) == S_OK && eos == TRUE,
                          "SocketByteStream::IsEndOfStream after Close (eos=%d)", (int)eos);
                    IMFByteStream_Release(bs);
                }
                closesocket(s);
            }
            fn_stop();
        }
        WSACleanup();
    }

    if (ro_page) VirtualFree(ro_page, 0, MEM_RELEASE);
    FreeLibrary(hmf);
}

/* ================================================================== 3. rstrtmgr H33-AV-05 */
typedef void (__cdecl *RM_STATUS_CB)(UINT);
typedef DWORD (WINAPI *pfn_RmStartSession)(DWORD *, DWORD, WCHAR *);
typedef DWORD (WINAPI *pfn_RmEndSession)(DWORD);
typedef DWORD (WINAPI *pfn_RmRegisterResources)(DWORD, UINT, LPCWSTR *, UINT, void *, UINT, LPCWSTR *);
typedef DWORD (WINAPI *pfn_RmShutdown)(DWORD, ULONG, RM_STATUS_CB);
typedef DWORD (WINAPI *pfn_RmRestart)(DWORD, DWORD, RM_STATUS_CB);

static void __cdecl rm_raising_cb(UINT pct)
{
    (void)pct;
    RaiseException(0xE0001440u, 0, 0, NULL);
}

struct rm_call_ctx {
    pfn_RmShutdown fn_shut;
    pfn_RmRestart fn_rest;
    DWORD sess;
    int do_restart;
};

static void rm_invoke(void *arg)
{
    struct rm_call_ctx *c = (struct rm_call_ctx *)arg;
    if (c->do_restart) c->fn_rest(c->sess, 0, rm_raising_cb);
    else c->fn_shut(c->sess, 0, rm_raising_cb);
}

static void test_rstrtmgr_unwind(void)
{
    HMODULE hrm = LoadLibraryA("rstrtmgr.dll");
    CHECK(hrm != NULL, "LoadLibrary(rstrtmgr.dll)");
    if (!hrm) return;

    pfn_RmStartSession fn_start = (pfn_RmStartSession)GetProcAddress(hrm, "RmStartSession");
    pfn_RmEndSession fn_end = (pfn_RmEndSession)GetProcAddress(hrm, "RmEndSession");
    pfn_RmRegisterResources fn_reg = (pfn_RmRegisterResources)GetProcAddress(hrm, "RmRegisterResources");
    pfn_RmShutdown fn_shut = (pfn_RmShutdown)GetProcAddress(hrm, "RmShutdown");
    pfn_RmRestart fn_rest = (pfn_RmRestart)GetProcAddress(hrm, "RmRestart");

    DWORD sess = 0;
    WCHAR key[64] = {};
    CHECK(fn_start && fn_start(&sess, 0, key) == ERROR_SUCCESS, "RmStartSession");
    if (fn_reg) {
        LPCWSTR files[1] = { L"C:\\nonexistent_h33_test_file.tmp" };
        CHECK(fn_reg(sess, 1, files, 0, NULL, 0, NULL) == ERROR_SUCCESS, "RmRegisterResources");
    }

    for (int iter = 0; iter < 8; iter++) {
        struct seh_node sn = { 0, 0 };
        struct rm_call_ctx ctx = { fn_shut, fn_rest, sess, iter & 1 };
        int caught = seh_run(rm_invoke, &ctx, &sn);
        CHECK(caught == 1 && sn.code == 0xE0001440u,
              "rstrtmgr %s unwind iter=%d caught=%d code=0x%08lx",
              (iter & 1) ? "RmRestart" : "RmShutdown", iter, caught, (unsigned long)sn.code);
    }

    /* Session & lock remain healthy after repeated SEH unwinds */
    CHECK(fn_shut(sess, 0, NULL) == ERROR_SUCCESS, "RmShutdown after unwinds");
    CHECK(fn_rest(sess, 0, NULL) == ERROR_SUCCESS, "RmRestart after unwinds");
    CHECK(fn_end && fn_end(sess) == ERROR_SUCCESS, "RmEndSession after unwinds");
    FreeLibrary(hrm);
}

/* ================================================================== 4. dsound_ds H33-PERF-13 */
static void test_dsound3d_probes(void)
{
    IDirectSound8 *ds = NULL;
    HRESULT hr = DirectSoundCreate8(NULL, &ds, NULL);
    CHECK(SUCCEEDED(hr) && ds != NULL, "DirectSoundCreate8 (hr=0x%08lx)", (unsigned long)hr);
    if (!ds) return;
    CHECK(SUCCEEDED(IDirectSound8_SetCooperativeLevel(ds, GetDesktopWindow(), DSSCL_PRIORITY)),
          "SetCooperativeLevel");

    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(ro_page != NULL, "VirtualAlloc ro_page dsound");
    if (ro_page) {
        /* Place valid dwSize = 64 in ro_page to test PAGE_READONLY GetAllParameters */
        *(DWORD *)ro_page = sizeof(DS3DBUFFER);
        DWORD old_prot = 0;
        VirtualProtect(ro_page, 4096, PAGE_READONLY, &old_prot);
    }

    /* Primary buffer -> Listener3D */
    DSBUFFERDESC pdesc;
    memset(&pdesc, 0, sizeof(pdesc));
    pdesc.dwSize = sizeof(pdesc);
    pdesc.dwFlags = DSBCAPS_PRIMARYBUFFER | DSBCAPS_CTRL3D;
    IDirectSoundBuffer *pbuf = NULL;
    CHECK(SUCCEEDED(IDirectSound8_CreateSoundBuffer(ds, &pdesc, &pbuf, NULL)) && pbuf, "Create primary 3D buf");
    if (pbuf) {
        IDirectSound3DListener *lis = NULL;
        CHECK(SUCCEEDED(IDirectSoundBuffer_QueryInterface(pbuf, &IID_IDirectSound3DListener, (void **)&lis)) && lis,
              "QI IDirectSound3DListener");
        if (lis) {
            CHECK(SUCCEEDED(IDirectSound3DListener_SetPosition(lis, 1.5f, -2.5f, 3.25f, DS3D_IMMEDIATE)), "Lis SetPosition");
            CHECK(SUCCEEDED(IDirectSound3DListener_SetVelocity(lis, 0.5f, 0.25f, -1.0f, DS3D_IMMEDIATE)), "Lis SetVelocity");
            CHECK(SUCCEEDED(IDirectSound3DListener_SetOrientation(lis, 0.0f, 0.0f, 1.0f, 0.0f, 1.0f, 0.0f, DS3D_IMMEDIATE)), "Lis SetOrientation");
            CHECK(SUCCEEDED(IDirectSound3DListener_SetDistanceFactor(lis, 2.0f, DS3D_IMMEDIATE)), "Lis SetDistanceFactor");
            CHECK(SUCCEEDED(IDirectSound3DListener_SetDopplerFactor(lis, 1.5f, DS3D_IMMEDIATE)), "Lis SetDopplerFactor");
            CHECK(SUCCEEDED(IDirectSound3DListener_SetRolloffFactor(lis, 0.75f, DS3D_IMMEDIATE)), "Lis SetRolloffFactor");

            D3DVECTOR pos = { 0, 0, 0 }, vel = { 0, 0, 0 }, fr = { 0, 0, 0 }, tp = { 0, 0, 0 };
            float df = 0, dop = 0, ro = 0;
            DS3DLISTENER lp;
            memset(&lp, 0, sizeof(lp));
            lp.dwSize = sizeof(lp);
            CHECK(SUCCEEDED(IDirectSound3DListener_GetPosition(lis, &pos)) && pos.x == 1.5f && pos.y == -2.5f && pos.z == 3.25f, "Lis GetPosition");
            CHECK(SUCCEEDED(IDirectSound3DListener_GetVelocity(lis, &vel)) && vel.x == 0.5f && vel.z == -1.0f, "Lis GetVelocity");
            CHECK(SUCCEEDED(IDirectSound3DListener_GetOrientation(lis, &fr, &tp)) && fr.z == 1.0f && tp.y == 1.0f, "Lis GetOrientation");
            CHECK(SUCCEEDED(IDirectSound3DListener_GetDistanceFactor(lis, &df)) && df == 2.0f, "Lis GetDistanceFactor");
            CHECK(SUCCEEDED(IDirectSound3DListener_GetDopplerFactor(lis, &dop)) && dop == 1.5f, "Lis GetDopplerFactor");
            CHECK(SUCCEEDED(IDirectSound3DListener_GetRolloffFactor(lis, &ro)) && ro == 0.75f, "Lis GetRolloffFactor");
            CHECK(SUCCEEDED(IDirectSound3DListener_GetAllParameters(lis, &lp)) && lp.vPosition.x == 1.5f && lp.flDistanceFactor == 2.0f, "Lis GetAllParameters");

            /* NULL and PAGE_READONLY fault-safe probes */
            CHECK(IDirectSound3DListener_GetPosition(lis, NULL) == DSERR_INVALIDPARAM, "Lis GetPosition NULL");
            CHECK(IDirectSound3DListener_GetPosition(lis, (D3DVECTOR *)ro_page) == DSERR_INVALIDPARAM, "Lis GetPosition RO");
            CHECK(IDirectSound3DListener_GetDistanceFactor(lis, (float *)ro_page) == DSERR_INVALIDPARAM, "Lis GetDistanceFactor RO");
            CHECK(IDirectSound3DListener_GetOrientation(lis, (D3DVECTOR *)ro_page, &tp) == DSERR_INVALIDPARAM, "Lis GetOrientation RO");
            CHECK(IDirectSound3DListener_GetAllParameters(lis, (DS3DLISTENER *)ro_page) == DSERR_INVALIDPARAM, "Lis GetAllParameters RO");
            IDirectSound3DListener_Release(lis);
        }
        IDirectSoundBuffer_Release(pbuf);
    }

    /* Secondary 3D buffer -> Buffer3D */
    WAVEFORMATEX wfx;
    memset(&wfx, 0, sizeof(wfx));
    wfx.wFormatTag = WAVE_FORMAT_PCM;
    wfx.nChannels = 1;
    wfx.nSamplesPerSec = 44100;
    wfx.wBitsPerSample = 16;
    wfx.nBlockAlign = 2;
    wfx.nAvgBytesPerSec = 88200;

    DSBUFFERDESC sdesc;
    memset(&sdesc, 0, sizeof(sdesc));
    sdesc.dwSize = sizeof(sdesc);
    sdesc.dwFlags = DSBCAPS_CTRL3D | DSBCAPS_GLOBALFOCUS;
    sdesc.dwBufferBytes = 4096;
    sdesc.lpwfxFormat = &wfx;
    IDirectSoundBuffer *sbuf = NULL;
    CHECK(SUCCEEDED(IDirectSound8_CreateSoundBuffer(ds, &sdesc, &sbuf, NULL)) && sbuf, "Create secondary 3D buf");
    if (sbuf) {
        IDirectSound3DBuffer *b3 = NULL;
        CHECK(SUCCEEDED(IDirectSoundBuffer_QueryInterface(sbuf, &IID_IDirectSound3DBuffer, (void **)&b3)) && b3,
              "QI IDirectSound3DBuffer");
        if (b3) {
            CHECK(SUCCEEDED(IDirectSound3DBuffer_SetPosition(b3, 4.0f, 5.0f, 6.0f, DS3D_IMMEDIATE)), "Buf3D SetPosition");
            CHECK(SUCCEEDED(IDirectSound3DBuffer_SetVelocity(b3, 1.0f, 2.0f, 3.0f, DS3D_IMMEDIATE)), "Buf3D SetVelocity");
            CHECK(SUCCEEDED(IDirectSound3DBuffer_SetConeAngles(b3, 30, 90, DS3D_IMMEDIATE)), "Buf3D SetConeAngles");
            CHECK(SUCCEEDED(IDirectSound3DBuffer_SetConeOrientation(b3, 0.0f, 1.0f, 0.0f, DS3D_IMMEDIATE)), "Buf3D SetConeOrientation");
            CHECK(SUCCEEDED(IDirectSound3DBuffer_SetConeOutsideVolume(b3, -500, DS3D_IMMEDIATE)), "Buf3D SetConeOutsideVolume");
            CHECK(SUCCEEDED(IDirectSound3DBuffer_SetMinDistance(b3, 2.5f, DS3D_IMMEDIATE)), "Buf3D SetMinDistance");
            CHECK(SUCCEEDED(IDirectSound3DBuffer_SetMaxDistance(b3, 250.0f, DS3D_IMMEDIATE)), "Buf3D SetMaxDistance");
            CHECK(SUCCEEDED(IDirectSound3DBuffer_SetMode(b3, DS3DMODE_HEADRELATIVE, DS3D_IMMEDIATE)), "Buf3D SetMode");

            D3DVECTOR pos = { 0, 0, 0 }, vel = { 0, 0, 0 }, ori = { 0, 0, 0 };
            DWORD ca_in = 0, ca_out = 0, mode = 0;
            LONG vol = 0;
            float dmin = 0, dmax = 0;
            DS3DBUFFER bp;
            memset(&bp, 0, sizeof(bp));
            bp.dwSize = sizeof(bp);
            CHECK(SUCCEEDED(IDirectSound3DBuffer_GetPosition(b3, &pos)) && pos.x == 4.0f && pos.z == 6.0f, "Buf3D GetPosition");
            CHECK(SUCCEEDED(IDirectSound3DBuffer_GetVelocity(b3, &vel)) && vel.y == 2.0f, "Buf3D GetVelocity");
            CHECK(SUCCEEDED(IDirectSound3DBuffer_GetConeAngles(b3, &ca_in, &ca_out)) && ca_in == 30 && ca_out == 90, "Buf3D GetConeAngles");
            CHECK(SUCCEEDED(IDirectSound3DBuffer_GetConeOrientation(b3, &ori)) && ori.y == 1.0f, "Buf3D GetConeOrientation");
            CHECK(SUCCEEDED(IDirectSound3DBuffer_GetConeOutsideVolume(b3, &vol)) && vol == -500, "Buf3D GetConeOutsideVolume");
            CHECK(SUCCEEDED(IDirectSound3DBuffer_GetMinDistance(b3, &dmin)) && dmin == 2.5f, "Buf3D GetMinDistance");
            CHECK(SUCCEEDED(IDirectSound3DBuffer_GetMaxDistance(b3, &dmax)) && dmax == 250.0f, "Buf3D GetMaxDistance");
            CHECK(SUCCEEDED(IDirectSound3DBuffer_GetMode(b3, &mode)) && mode == DS3DMODE_HEADRELATIVE, "Buf3D GetMode");
            CHECK(SUCCEEDED(IDirectSound3DBuffer_GetAllParameters(b3, &bp)) && bp.vPosition.x == 4.0f && bp.flMaxDistance == 250.0f, "Buf3D GetAllParameters");

            CHECK(IDirectSound3DBuffer_GetPosition(b3, NULL) == DSERR_INVALIDPARAM, "Buf3D GetPosition NULL");
            CHECK(IDirectSound3DBuffer_GetPosition(b3, (D3DVECTOR *)ro_page) == DSERR_INVALIDPARAM, "Buf3D GetPosition RO");
            CHECK(IDirectSound3DBuffer_GetConeAngles(b3, NULL, NULL) == DSERR_INVALIDPARAM, "Buf3D GetConeAngles both NULL");
            CHECK(IDirectSound3DBuffer_GetConeAngles(b3, (DWORD *)ro_page, NULL) == DSERR_INVALIDPARAM, "Buf3D GetConeAngles RO");
            CHECK(IDirectSound3DBuffer_GetMinDistance(b3, (float *)ro_page) == DSERR_INVALIDPARAM, "Buf3D GetMinDistance RO");
            CHECK(IDirectSound3DBuffer_GetMaxDistance(b3, (float *)ro_page) == DSERR_INVALIDPARAM, "Buf3D GetMaxDistance RO");
            CHECK(IDirectSound3DBuffer_GetMode(b3, (DWORD *)ro_page) == DSERR_INVALIDPARAM, "Buf3D GetMode RO");
            CHECK(IDirectSound3DBuffer_GetAllParameters(b3, (DS3DBUFFER *)ro_page) == DSERR_INVALIDPARAM, "Buf3D GetAllParameters RO");
            IDirectSound3DBuffer_Release(b3);
        }
        IDirectSoundBuffer_Release(sbuf);
    }

    if (ro_page) VirtualFree(ro_page, 0, MEM_RELEASE);
    IDirectSound8_Release(ds);
}

/* ================================================================== 5. dshow_classes H33-SC-07 */
static void test_dshow_filter_mapper(void)
{
    IFilterMapper2 *fm2 = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_FilterMapper2, NULL, CLSCTX_INPROC_SERVER,
                                  &kIID_IFilterMapper2, (void **)&fm2);
    CHECK(SUCCEEDED(hr) && fm2 != NULL, "CoCreateInstance FilterMapper2 (hr=0x%08lx)", (unsigned long)hr);
    if (!fm2) return;

    const int NF = 12;
    GUID clsids[12];
    REGFILTER2 rf2;
    memset(&rf2, 0, sizeof(rf2));
    rf2.dwVersion = 1;
    rf2.dwMerit = 0x600000;

    for (int i = 0; i < NF; i++) {
        clsids[i].Data1 = 0xD3301440u + (DWORD)i;
        clsids[i].Data2 = 0x7B3Du;
        clsids[i].Data3 = 0x4E8Au;
        clsids[i].Data4[0] = 0x92; clsids[i].Data4[1] = 0x15;
        clsids[i].Data4[2] = 0x3C; clsids[i].Data4[3] = 0x6F;
        clsids[i].Data4[4] = 0x4A; clsids[i].Data4[5] = 0x81;
        clsids[i].Data4[6] = 0xD2; clsids[i].Data4[7] = (BYTE)(0x10 + i);

        WCHAR nm[32];
        swprintf(nm, 32, L"H33TestFilter_%d", i);
        IMoniker *mk = NULL;
        hr = IFilterMapper2_RegisterFilter(fm2, &clsids[i], nm, &mk, &kCLSID_LegacyAmCat, NULL, &rf2);
        CHECK(hr == S_OK && mk != NULL, "RegisterFilter[%d] (hr=0x%08lx)", i, (unsigned long)hr);
        if (mk) IMoniker_Release(mk);
    }

    /* Unregister even-indexed filters first (exercises single-pass compaction) */
    for (int i = 0; i < NF; i += 2) {
        hr = IFilterMapper2_UnregisterFilter(fm2, &kCLSID_LegacyAmCat, NULL, &clsids[i]);
        CHECK(hr == S_OK, "UnregisterFilter even[%d] (hr=0x%08lx)", i, (unsigned long)hr);
        /* Second unregister of already-removed filter must fail with 0x80070002 */
        hr = IFilterMapper2_UnregisterFilter(fm2, &kCLSID_LegacyAmCat, NULL, &clsids[i]);
        CHECK(hr == (HRESULT)0x80070002u, "UnregisterFilter even[%d] twice (hr=0x%08lx)", i, (unsigned long)hr);
    }

    /* Verify odd-indexed surviving filters remained intact and can be unregistered once */
    for (int i = 1; i < NF; i += 2) {
        hr = IFilterMapper2_UnregisterFilter(fm2, &kCLSID_LegacyAmCat, NULL, &clsids[i]);
        CHECK(hr == S_OK, "UnregisterFilter surviving odd[%d] (hr=0x%08lx)", i, (unsigned long)hr);
        hr = IFilterMapper2_UnregisterFilter(fm2, &kCLSID_LegacyAmCat, NULL, &clsids[i]);
        CHECK(hr == (HRESULT)0x80070002u, "UnregisterFilter odd[%d] twice (hr=0x%08lx)", i, (unsigned long)hr);
    }

    IFilterMapper2_Release(fm2);
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx");

    test_mshtml_dom_collection();
    test_mf_ext_probes();
    test_rstrtmgr_unwind();
    test_dsound3d_probes();
    test_dshow_filter_mapper();

    CoUninitialize();
    if (g_fails != 0) {
        printf("TEST_H33_P1_DOM_INET_DSH_1440 FAIL (%d/%d failed)\n", g_fails, g_checks);
        return 1;
    }
    printf("TEST_H33_P1_DOM_INET_DSH_1440 OK (%d checks)\n", g_checks);
    return 0;
}
