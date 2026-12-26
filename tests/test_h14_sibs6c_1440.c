/*
 * Regression test for Hunt-14 Priority #6 COM/Satellite/Sys Slice:
 *   SIB-H14P6A-OLEAUT-VCT: tt_VariantChangeTypeEx SEH unwind leak of local VARIANTs
 *                          (s across QueryInterface & tt_VariantClear(dst), r across
 *                          tt_VariantClear(dst), disp across Invoke(DISPID_VALUE),
 *                          v across recursive VariantChangeTypeEx).
 *   SIB-P6-13 / SIB-P6-14: Non-throwing std::shared_ptr / std::unique_ptr allocation
 *                          paths across oleaut32, profile, cfb, propsheet, rstrtmgr,
 *                          dssenh, p123_com_classes (smoke exercise).
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <oaidl.h>
#include <oleauto.h>
#include <objbase.h>
#include <wincrypt.h>
#include <prsht.h>
#include <setjmp.h>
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

/* ---- Dual-arch SEH harness ---- */
struct seh_node { volatile LONG asked; DWORD code; };
#ifdef __x86_64__
extern int seh_call(void (*fn)(void *), void *arg, struct seh_node *n);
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

/* ---- Function pointers ---- */
typedef HRESULT (WINAPI *pfn_VariantChangeTypeEx)(VARIANT *, const VARIANT *, LCID, USHORT, VARTYPE);
typedef HRESULT (WINAPI *pfn_VariantClear)(VARIANT *);
typedef SAFEARRAY *(WINAPI *pfn_SafeArrayCreateVector)(VARTYPE, LONG, ULONG);
typedef HRESULT (WINAPI *pfn_SafeArrayPutElement)(SAFEARRAY *, LONG *, void *);
typedef HRESULT (WINAPI *pfn_SafeArrayDestroy)(SAFEARRAY *);
typedef HRESULT (WINAPI *pfn_StgCreateDocfile)(const WCHAR *, DWORD, DWORD, IStorage **);
typedef HRESULT (WINAPI *pfn_CoInitializeEx)(void *, DWORD);
typedef void (WINAPI *pfn_CoUninitialize)(void);
typedef HRESULT (WINAPI *pfn_CoCreateInstance)(REFCLSID, IUnknown *, DWORD, REFIID, void **);
typedef HPROPSHEETPAGE (WINAPI *pfn_CreatePropertySheetPageW)(const PROPSHEETPAGEW *);
typedef BOOL (WINAPI *pfn_DestroyPropertySheetPage)(HPROPSHEETPAGE);
typedef DWORD (WINAPI *pfn_RmStartSession)(DWORD *, DWORD, WCHAR *);
typedef DWORD (WINAPI *pfn_RmEndSession)(DWORD);

static pfn_VariantChangeTypeEx g_VariantChangeTypeEx;
static pfn_VariantClear g_VariantClear;
static pfn_SafeArrayCreateVector g_SafeArrayCreateVector;
static pfn_SafeArrayPutElement g_SafeArrayPutElement;
static pfn_SafeArrayDestroy g_SafeArrayDestroy;

/* ---- Mock IDispatch / IUnknown objects for SIB-H14P6A-OLEAUT-VCT ---- */
typedef struct TrackDisp {
    IDispatchVtbl *lpVtbl;
    volatile LONG refs;
    DWORD qi_throw_code;
    DWORD rel_throw_code;
    DWORD inv_throw_code;
    int qi_allow_disp;
    struct TrackDisp *inv_ret_elem; /* if non-NULL, Invoke returns VT_ARRAY|VT_UNKNOWN holding this */
    struct TrackDisp *qi_ret_obj;   /* if non-NULL, QI(IDispatch) returns this */
} TrackDisp;

static const GUID kIID_IUnknown = { 0x00000000, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const GUID kIID_IDispatch = { 0x00020400, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };

static HRESULT STDMETHODCALLTYPE td_qi(IDispatch *iface, REFIID riid, void **ppv)
{
    TrackDisp *self = (TrackDisp *)iface;
    if (self->qi_throw_code)
        RaiseException(self->qi_throw_code, 0, 0, NULL);
    if (!ppv) return E_POINTER;
    if (memcmp(riid, &kIID_IUnknown, sizeof(GUID)) == 0 ||
        (self->qi_allow_disp && memcmp(riid, &kIID_IDispatch, sizeof(GUID)) == 0)) {
        TrackDisp *ret = (self->qi_ret_obj && memcmp(riid, &kIID_IDispatch, sizeof(GUID)) == 0) ? self->qi_ret_obj : self;
        InterlockedIncrement(&ret->refs);
        *ppv = (IDispatch *)ret;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}

static ULONG STDMETHODCALLTYPE td_addref(IDispatch *iface)
{
    TrackDisp *self = (TrackDisp *)iface;
    return (ULONG)InterlockedIncrement(&self->refs);
}

static ULONG STDMETHODCALLTYPE td_release(IDispatch *iface)
{
    TrackDisp *self = (TrackDisp *)iface;
    ULONG r = (ULONG)InterlockedDecrement(&self->refs);
    if (self->rel_throw_code)
        RaiseException(self->rel_throw_code, 0, 0, NULL);
    return r;
}

static HRESULT STDMETHODCALLTYPE td_gti_cnt(IDispatch *iface, UINT *pct) { (void)iface; *pct = 0; return S_OK; }
static HRESULT STDMETHODCALLTYPE td_gti(IDispatch *iface, UINT i, LCID l, ITypeInfo **pp) { (void)iface; (void)i; (void)l; *pp = NULL; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE td_gid(IDispatch *iface, REFIID r, LPOLESTR *n, UINT c, LCID l, DISPID *d) { (void)iface; (void)r; (void)n; (void)c; (void)l; (void)d; return DISP_E_UNKNOWNNAME; }

static HRESULT STDMETHODCALLTYPE td_invoke(IDispatch *iface, DISPID id, REFIID riid, LCID lcid, WORD flags,
                                           DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *argerr)
{
    TrackDisp *self = (TrackDisp *)iface;
    (void)id; (void)riid; (void)lcid; (void)flags; (void)dp; (void)ei; (void)argerr;
    if (self->inv_throw_code)
        RaiseException(self->inv_throw_code, 0, 0, NULL);
    if (res && self->inv_ret_elem) {
        SAFEARRAY *sa = g_SafeArrayCreateVector(VT_UNKNOWN, 0, 1);
        LONG idx = 0;
        if (!sa) return E_OUTOFMEMORY;
        g_SafeArrayPutElement(sa, &idx, (IUnknown *)self->inv_ret_elem);
        res->vt = VT_ARRAY | VT_UNKNOWN;
        res->parray = sa;
        return S_OK;
    }
    if (res) {
        res->vt = VT_I4;
        res->lVal = 42;
    }
    return S_OK;
}

static IDispatchVtbl g_td_vtbl = {
    td_qi, td_addref, td_release, td_gti_cnt, td_gti, td_gid, td_invoke
};

struct vct_args {
    VARIANT *dst;
    const VARIANT *src;
    VARTYPE vt;
    HRESULT hr;
};

static void run_vct(void *p)
{
    struct vct_args *a = (struct vct_args *)p;
    a->hr = g_VariantChangeTypeEx(a->dst, a->src, 0x0409, 0, a->vt);
}

static void test_oleaut_vct_seh(void)
{
    /* 1. VT_UNKNOWN -> VT_DISPATCH where src->QueryInterface raises SEH: s.punkVal must not leak */
    {
        TrackDisp src_obj = { &g_td_vtbl, 1, 0xE0001440u, 0, 0, 1, NULL };
        VARIANT src, dst;
        memset(&src, 0, sizeof(src));
        memset(&dst, 0, sizeof(dst));
        src.vt = VT_UNKNOWN;
        src.punkVal = (IUnknown *)&src_obj;

        struct vct_args a = { &dst, &src, VT_DISPATCH, S_OK };
        struct seh_node n = { 0, 0 };
        int caught = seh_call(run_vct, &a, &n);
        CHECK(caught == 1 && n.code == 0xE0001440u,
              "vct QI SEH: caught=%d code=0x%lx", caught, (unsigned long)n.code);
        CHECK(src_obj.refs == 1,
              "SIB-H14P6A-OLEAUT-VCT QI SEH leaked s.punkVal: refs=%ld (want 1)", (long)src_obj.refs);
    }

    /* 2. Same-VT copy (VT_UNKNOWN -> VT_UNKNOWN) where dst->Release raises SEH: s must not leak */
    {
        TrackDisp src_obj = { &g_td_vtbl, 1, 0, 0, 0, 1, NULL };
        TrackDisp dst_obj = { &g_td_vtbl, 2, 0, 0xE0001441u, 0, 1, NULL };
        VARIANT src, dst;
        memset(&src, 0, sizeof(src));
        memset(&dst, 0, sizeof(dst));
        src.vt = VT_UNKNOWN;
        src.punkVal = (IUnknown *)&src_obj;
        dst.vt = VT_UNKNOWN;
        dst.punkVal = (IUnknown *)&dst_obj;

        struct vct_args a = { &dst, &src, VT_UNKNOWN, S_OK };
        struct seh_node n = { 0, 0 };
        int caught = seh_call(run_vct, &a, &n);
        CHECK(caught == 1 && n.code == 0xE0001441u,
              "vct same-vt dst Release SEH: caught=%d code=0x%lx", caught, (unsigned long)n.code);
        CHECK(src_obj.refs == 1,
              "SIB-H14P6A-OLEAUT-VCT same-vt dst SEH leaked s: refs=%ld (want 1)", (long)src_obj.refs);
        CHECK(dst_obj.refs == 1, "dst_obj refs=%ld (want 1)", (long)dst_obj.refs);
    }

    /* 3. VT_UNKNOWN -> VT_DISPATCH where QI succeeds and dst->Release raises SEH: r must not leak */
    {
        TrackDisp src_obj = { &g_td_vtbl, 1, 0, 0, 0, 1, NULL };
        TrackDisp dst_obj = { &g_td_vtbl, 2, 0, 0xE0001442u, 0, 1, NULL };
        VARIANT src, dst;
        memset(&src, 0, sizeof(src));
        memset(&dst, 0, sizeof(dst));
        src.vt = VT_UNKNOWN;
        src.punkVal = (IUnknown *)&src_obj;
        dst.vt = VT_UNKNOWN;
        dst.punkVal = (IUnknown *)&dst_obj;

        struct vct_args a = { &dst, &src, VT_DISPATCH, S_OK };
        struct seh_node n = { 0, 0 };
        int caught = seh_call(run_vct, &a, &n);
        CHECK(caught == 1 && n.code == 0xE0001442u,
              "vct converted dst Release SEH: caught=%d code=0x%lx", caught, (unsigned long)n.code);
        CHECK(src_obj.refs == 1,
              "SIB-H14P6A-OLEAUT-VCT converted dst SEH leaked r: refs=%ld (want 1)", (long)src_obj.refs);
    }

    /* 4. VT_DISPATCH -> VT_I4 where Invoke(DISPID_VALUE) raises SEH: disp must not leak */
    {
        TrackDisp disp_obj = { &g_td_vtbl, 1, 0, 0, 0xE0001443u, 1, NULL };
        VARIANT src, dst;
        memset(&src, 0, sizeof(src));
        memset(&dst, 0, sizeof(dst));
        src.vt = VT_DISPATCH;
        src.pdispVal = (IDispatch *)&disp_obj;

        struct vct_args a = { &dst, &src, VT_I4, S_OK };
        struct seh_node n = { 0, 0 };
        int caught = seh_call(run_vct, &a, &n);
        CHECK(caught == 1 && n.code == 0xE0001443u,
              "vct Invoke SEH: caught=%d code=0x%lx", caught, (unsigned long)n.code);
        CHECK(disp_obj.refs == 1,
              "SIB-H14P6A-OLEAUT-VCT Invoke SEH leaked disp: refs=%ld (want 1)", (long)disp_obj.refs);
    }

    /* 5. VT_DISPATCH -> VT_ARRAY|VT_UNKNOWN where Invoke returns SAFEARRAY(elem) and recursive
          VariantChangeTypeEx hits dst->Release SEH: BOTH v and recursive s must unwind cleanly */
    {
        TrackDisp elem_obj = { &g_td_vtbl, 1, 0, 0, 0, 1, NULL };
        TrackDisp disp_obj = { &g_td_vtbl, 1, 0, 0, 0, 1, &elem_obj };
        TrackDisp dst_obj  = { &g_td_vtbl, 2, 0, 0xE0001444u, 0, 1, NULL };
        VARIANT src, dst;
        memset(&src, 0, sizeof(src));
        memset(&dst, 0, sizeof(dst));
        src.vt = VT_DISPATCH;
        src.pdispVal = (IDispatch *)&disp_obj;
        dst.vt = VT_UNKNOWN;
        dst.punkVal = (IUnknown *)&dst_obj;

        struct vct_args a = { &dst, &src, VT_ARRAY | VT_UNKNOWN, S_OK };
        struct seh_node n = { 0, 0 };
        int caught = seh_call(run_vct, &a, &n);
        CHECK(caught == 1 && n.code == 0xE0001444u,
              "vct recursive Invoke->dst SEH: caught=%d code=0x%lx", caught, (unsigned long)n.code);
        CHECK(disp_obj.refs == 1, "disp_obj refs=%ld (want 1)", (long)disp_obj.refs);
        CHECK(elem_obj.refs == 1,
              "SIB-H14P6A-OLEAUT-VCT recursive Invoke SEH leaked v/s safearray: elem refs=%ld (want 1)",
              (long)elem_obj.refs);
    }

    /* 5b. VT_DISPATCH -> VT_ARRAY|VT_UNKNOWN where Invoke returns SAFEARRAY(elem) and disp->Release raises SEH:
           v must already be guarded by hv_undo across disp->Release() */
    {
        TrackDisp elem_obj = { &g_td_vtbl, 1, 0, 0, 0, 1, NULL };
        TrackDisp disp_obj = { &g_td_vtbl, 1, 0, 0xE0001445u, 0, 1, &elem_obj };
        VARIANT src, dst;
        memset(&src, 0, sizeof(src));
        memset(&dst, 0, sizeof(dst));
        src.vt = VT_DISPATCH;
        src.pdispVal = (IDispatch *)&disp_obj;

        struct vct_args a = { &dst, &src, VT_ARRAY | VT_UNKNOWN, S_OK };
        struct seh_node n = { 0, 0 };
        int caught = seh_call(run_vct, &a, &n);
        CHECK(caught == 1 && n.code == 0xE0001445u,
              "vct Invoke->disp Release SEH: caught=%d code=0x%lx", caught, (unsigned long)n.code);
        CHECK(disp_obj.refs == 1, "disp_obj refs=%ld (want 1)", (long)disp_obj.refs);
        CHECK(elem_obj.refs == 1,
              "SIB-H14P6A-OLEAUT-VCT disp->Release SEH leaked Invoke result v: elem refs=%ld (want 1)",
              (long)elem_obj.refs);
    }

    /* 5c. VT_UNKNOWN -> VT_DISPATCH where QI succeeds returning out_obj and punk->Release raises SEH:
           r.punkVal (out_obj) must not leak */
    {
        TrackDisp out_obj = { &g_td_vtbl, 1, 0, 0, 0, 1, NULL, NULL };
        TrackDisp src_obj = { &g_td_vtbl, 1, 0, 0xE0001446u, 0, 1, NULL, &out_obj };
        VARIANT src, dst;
        memset(&src, 0, sizeof(src));
        memset(&dst, 0, sizeof(dst));
        src.vt = VT_UNKNOWN;
        src.punkVal = (IUnknown *)&src_obj;

        struct vct_args a = { &dst, &src, VT_DISPATCH, S_OK };
        struct seh_node n = { 0, 0 };
        int caught = seh_call(run_vct, &a, &n);
        CHECK(caught == 1 && n.code == 0xE0001446u,
              "vct QI->punk Release SEH: caught=%d code=0x%lx", caught, (unsigned long)n.code);
        CHECK(src_obj.refs == 1, "src_obj refs=%ld (want 1)", (long)src_obj.refs);
        CHECK(out_obj.refs == 1,
              "SIB-H14P6A-OLEAUT-VCT punk->Release SEH leaked r.punkVal: out refs=%ld (want 1)", (long)out_obj.refs);
    }

    /* 6. Normal happy paths stay intact */
    {
        TrackDisp disp_obj = { &g_td_vtbl, 1, 0, 0, 0, 1, NULL };
        VARIANT src, dst;
        memset(&src, 0, sizeof(src));
        memset(&dst, 0, sizeof(dst));
        src.vt = VT_DISPATCH;
        src.pdispVal = (IDispatch *)&disp_obj;
        HRESULT hr = g_VariantChangeTypeEx(&dst, &src, 0x0409, 0, VT_I4);
        CHECK(hr == S_OK && dst.vt == VT_I4 && dst.lVal == 42,
              "normal disp->I4: hr=0x%lx vt=%u val=%ld", (unsigned long)hr, dst.vt, (long)dst.lVal);
        CHECK(disp_obj.refs == 1, "normal disp->I4 refs=%ld", (long)disp_obj.refs);
    }
}

static INT_PTR CALLBACK dummy_dlg_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    (void)h; (void)m; (void)w; (void)l;
    return FALSE;
}

static void test_nothrow_alloc_smoke(void)
{
    /* profile.cpp: WritePrivateProfileStringW / GetPrivateProfileStringW */
    {
        WCHAR tmpdir[MAX_PATH] = {0}, inipath[MAX_PATH] = {0}, val[64] = {0};
        DWORD n = GetTempPathW(MAX_PATH, tmpdir);
        CHECK(n > 0 && n < MAX_PATH - 32, "GetTempPathW failed");
        wsprintfW(inipath, L"%sh14_sibs6c_%lu.ini", tmpdir, (unsigned long)GetCurrentProcessId());
        BOOL ok = WritePrivateProfileStringW(L"sec", L"key", L"val1440", inipath);
        CHECK(ok, "WritePrivateProfileStringW failed err=%lu", (unsigned long)GetLastError());
        DWORD len = GetPrivateProfileStringW(L"sec", L"key", L"def", val, 64, inipath);
        CHECK(len == 7 && lstrcmpW(val, L"val1440") == 0, "GetPrivateProfileStringW len=%lu", (unsigned long)len);
        DeleteFileW(inipath);
    }

    /* cfb.cpp: StgCreateDocfile + CreateStream + Write + Read */
    HMODULE hOle32 = LoadLibraryA("ole32.dll");
    if (hOle32) {
        pfn_StgCreateDocfile pStgCreate = (pfn_StgCreateDocfile)GetProcAddress(hOle32, "StgCreateDocfile");
        pfn_CoInitializeEx pCoInit = (pfn_CoInitializeEx)GetProcAddress(hOle32, "CoInitializeEx");
        pfn_CoUninitialize pCoUninit = (pfn_CoUninitialize)GetProcAddress(hOle32, "CoUninitialize");
        pfn_CoCreateInstance pCoCreate = (pfn_CoCreateInstance)GetProcAddress(hOle32, "CoCreateInstance");
        if (pCoInit) pCoInit(NULL, 0);
        if (pStgCreate) {
            IStorage *stg = NULL;
            HRESULT hr = pStgCreate(NULL, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE | STGM_DELETEONRELEASE, 0, &stg);
            CHECK(hr == S_OK && stg != NULL, "StgCreateDocfile hr=0x%lx", (unsigned long)hr);
            if (stg) {
                IStream *stm = NULL;
                hr = stg->lpVtbl->CreateStream(stg, L"S1", STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &stm);
                CHECK(hr == S_OK && stm != NULL, "CreateStream hr=0x%lx", (unsigned long)hr);
                if (stm) {
                    ULONG wr = 0;
                    hr = stm->lpVtbl->Write(stm, "hello", 5, &wr);
                    CHECK(hr == S_OK && wr == 5, "IStream::Write hr=0x%lx wr=%lu", (unsigned long)hr, (unsigned long)wr);
                    stm->lpVtbl->Release(stm);
                }
                stg->lpVtbl->Release(stg);
            }
        }
        /* p123_com_classes.cpp: CLSID_XMLDocument (CFC399AF-D876-11D0-9C10-00C04FC99C8E) */
        if (pCoCreate) {
            static const GUID clsid_xml = { 0xCFC399AF, 0xD876, 0x11D0, { 0x9C, 0x10, 0x00, 0xC0, 0x4F, 0xC9, 0x9C, 0x8E } };
            IUnknown *unk = NULL;
            HRESULT hr = pCoCreate(&clsid_xml, NULL, CLSCTX_INPROC_SERVER, &kIID_IUnknown, (void **)&unk);
            CHECK(hr == S_OK && unk != NULL, "CoCreateInstance(CLSID_XMLDocument) hr=0x%lx", (unsigned long)hr);
            if (unk) unk->lpVtbl->Release(unk);
        }
        if (pCoUninit) pCoUninit();
    }

    /* propsheet.cpp: CreatePropertySheetPageW / DestroyPropertySheetPage */
    HMODULE hComCtl = LoadLibraryA("comctl32.dll");
    if (hComCtl) {
        pfn_CreatePropertySheetPageW pCreate = (pfn_CreatePropertySheetPageW)GetProcAddress(hComCtl, "CreatePropertySheetPageW");
        pfn_DestroyPropertySheetPage pDestroy = (pfn_DestroyPropertySheetPage)GetProcAddress(hComCtl, "DestroyPropertySheetPage");
        if (pCreate && pDestroy) {
            PROPSHEETPAGEW psp;
            memset(&psp, 0, sizeof(psp));
            psp.dwSize = sizeof(psp);
            psp.pfnDlgProc = dummy_dlg_proc;
            HPROPSHEETPAGE hp = pCreate(&psp);
            CHECK(hp != NULL, "CreatePropertySheetPageW failed");
            if (hp) CHECK(pDestroy(hp), "DestroyPropertySheetPage failed");
        }
    }

    /* rstrtmgr.cpp: RmStartSession / RmEndSession */
    HMODULE hRm = LoadLibraryA("rstrtmgr.dll");
    if (hRm) {
        pfn_RmStartSession pStart = (pfn_RmStartSession)GetProcAddress(hRm, "RmStartSession");
        pfn_RmEndSession pEnd = (pfn_RmEndSession)GetProcAddress(hRm, "RmEndSession");
        if (pStart && pEnd) {
            DWORD sess = 0;
            WCHAR key[64] = {0};
            DWORD rc = pStart(&sess, 0, key);
            CHECK(rc == ERROR_SUCCESS, "RmStartSession rc=%lu", (unsigned long)rc);
            if (rc == ERROR_SUCCESS) {
                rc = pEnd(sess);
                CHECK(rc == ERROR_SUCCESS, "RmEndSession rc=%lu", (unsigned long)rc);
            }
        }
    }

    /* dssenh.cpp: CryptAcquireContextW(PROV_DSS_DH) + CryptCreateHash + CryptDuplicateHash */
    {
        HCRYPTPROV hProv = 0;
        BOOL ok = CryptAcquireContextW(&hProv, NULL, NULL, PROV_DSS_DH, CRYPT_VERIFYCONTEXT);
        CHECK(ok && hProv != 0, "CryptAcquireContextW(PROV_DSS_DH) err=%lu", (unsigned long)GetLastError());
        if (ok) {
            HCRYPTHASH hHash = 0, hDup = 0;
            CHECK(CryptCreateHash(hProv, CALG_SHA1, 0, 0, &hHash), "CryptCreateHash failed");
            if (hHash) {
                CHECK(CryptDuplicateHash(hHash, NULL, 0, &hDup), "CryptDuplicateHash failed");
                if (hDup) CryptDestroyHash(hDup);
                CryptDestroyHash(hHash);
            }
            CryptReleaseContext(hProv, 0);
        }
    }
}

int main(void)
{
    HMODULE hOa = LoadLibraryA("oleaut32.dll");
    if (!hOa) { fprintf(stderr, "FAIL: LoadLibrary(oleaut32.dll)\n"); return 1; }
    g_VariantChangeTypeEx = (pfn_VariantChangeTypeEx)GetProcAddress(hOa, "VariantChangeTypeEx");
    g_VariantClear = (pfn_VariantClear)GetProcAddress(hOa, "VariantClear");
    g_SafeArrayCreateVector = (pfn_SafeArrayCreateVector)GetProcAddress(hOa, "SafeArrayCreateVector");
    g_SafeArrayPutElement = (pfn_SafeArrayPutElement)GetProcAddress(hOa, "SafeArrayPutElement");
    g_SafeArrayDestroy = (pfn_SafeArrayDestroy)GetProcAddress(hOa, "SafeArrayDestroy");
    CHECK(g_VariantChangeTypeEx && g_VariantClear && g_SafeArrayCreateVector && g_SafeArrayPutElement && g_SafeArrayDestroy,
          "oleaut32 exports missing");

    if (!g_fails) {
        test_oleaut_vct_seh();
        test_nothrow_alloc_smoke();
    }

    if (g_fails) {
        fprintf(stderr, "TEST_H14_SIBS6C_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H14_SIBS6C_1440 OK\n");
    return 0;
}
