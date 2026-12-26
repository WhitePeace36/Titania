/*
 * Hunt-15 P4C Shell / Shlwapi / ShCore / IEFrame / URLMon regression tests:
 *   - H15I-1  (ieframe_webbrowser.cpp): ClassTypeInfo::ReleaseTypeAttr forged/stack/double-free
 *   - H15I-17 (ieframe_webbrowser.cpp): query_ambient VARIANT leak, GoBack SEH unwind, wb_wndproc SEH unwind
 *   - H15I-2/21 (shell32_ui.cpp):       ImageList IImageList::Copy punkSrc & concurrent Initialize safety
 *   - H15I-3  (shell_ext.cpp):          AccEnumVariantTearOff::Next re-entrant Release UAF + SEH ref leak
 *   - H15I-4  (shlwapi.cpp, shcore_ext.cpp): Stream::CopyTo, StreamOverRas::CopyTo, tt_stream_inside spoofed-vtable downcast
 *   - H15I-8  (shlwapi_misc.cpp):       GetShellSecurityDescriptor two-pass rgsup TOCTOU
 *   - H15I-10 (shcore_ext.cpp):         SHTaskPoolQueueTask, IStream_Copy/WriteStr/ReadStr unprobed vtables & SEH unwind
 *   - H15I-11 (urlmon.cpp):             CoInternetParseIUri, CoInternetCombineIUri, CoInternetGetSecurityUrlEx,
 *                                       CreateURLMonikerEx2, BindAsyncMoniker unprobed COM; FindMediaTypeClass &
 *                                       HlinkSimpleNavigateToMoniker SEH ref leaks
 *   - H15I-19 (urlmon.cpp):             BindProtocolObj read_inner_with_buf in_sniff copy & ReportData SEH UnwindUndo
 *   - H15I-14 (shlwapi_stream.cpp):     FileStream CopyTo(NULL) STG_E_INVALIDPOINTER & unprobed out pointers
 *   - H15I-18 (shlwapi_com.cpp, shlwapi_ext.cpp, shell32_ui.cpp):
 *                                       IUnknown_HandleIRestrict, SHIsExpandableFolder, SHInvokeCommand SEH leaks;
 *                                       ZoneComputePaneSize WM_GETFONT SEH HDC leak
 *   - H15I-22 (shlwapi_path.cpp):       PathUnExpandEnvStringsW/A path-component boundary check
 *   - H15I-23 (shell32_menu.cpp):       ContextMenu::InvokeCommand CMIC_MASK_UNICODE / CMINVOKECOMMANDINFOEX
 */
#define CINTERFACE
#define COBJMACROS
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <shlobj.h>
#include <shlwapi.h>
#include <urlmon.h>
#include <commoncontrols.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); fflush(stderr); } \
} while (0)

#define TEST_EXC 0xE0001540u

/* ---- Portable SEH wrapper (x64 & i386 mingw-gcc) ---- */
struct seh_node {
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
__attribute__((used)) EXCEPTION_DISPOSITION seh_call_handler(
    EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
{
    struct seh_node *n = *(struct seh_node **)((char *)frame + 32);
    if (r->ExceptionFlags & 0x66) return ExceptionContinueSearch;
    n->code = r->ExceptionCode;
    RtlUnwindEx(frame, seh_call_land, r, (void *)1, c, d->HistoryTable);
    return ExceptionContinueSearch;
}
#else
struct seh_frame { struct seh_frame *prev; void *handler; struct seh_node *n; jmp_buf jb; };
static EXCEPTION_DISPOSITION __cdecl seh_call_handler(
    EXCEPTION_RECORD *r, struct seh_frame *f, CONTEXT *c, void *d)
{
    (void)c; (void)d;
    if (r->ExceptionFlags & 6) return ExceptionContinueSearch;
    f->n->code = r->ExceptionCode;
    RtlUnwind(f, NULL, r, 0);
    longjmp(f->jb, 1);
}
static __attribute__((noinline)) int seh_call(void (*fn)(void *), void *arg, struct seh_node *n)
{
    volatile int caught = 0;
    volatile struct seh_frame f;
    f.prev = (struct seh_frame *)__readfsdword(0);
    f.handler = (void *)seh_call_handler;
    f.n = n;
    __writefsdword(0, (DWORD)&f);
    if (!setjmp(*(jmp_buf *)&f.jb)) fn(arg); else caught = 1;
    __writefsdword(0, (DWORD)f.prev);
    return caught;
}
#endif

static const GUID kIID_IUnknown               = { 0x00000000, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IDispatch              = { 0x00020400, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IStream                = { 0x0000000c, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IClassFactory          = { 0x00000001, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IServiceProvider       = { 0x6d5140c1, 0x7436, 0x11ce, { 0x80,0x34,0x00,0xaa,0x00,0x60,0x09,0xfa } };
static const GUID kIID_IEnumVARIANT           = { 0x00020404, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IAccessible            = { 0x618736e0, 0x3c3d, 0x11cf, { 0x81,0x0c,0x00,0xaa,0x00,0x38,0x9b,0x71 } };
static const GUID kIID_IOleObject             = { 0x00000112, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IOleClientSite         = { 0x00000118, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IOleControl            = { 0xb196b288, 0xbab4, 0x101a, { 0xb6,0x9c,0x00,0xaa,0x00,0x34,0x1d,0x07 } };
static const GUID kIID_IProvideClassInfo2     = { 0xa6bc3ac0, 0xdbaa, 0x11ce, { 0x9d,0xe3,0x00,0xaa,0x00,0x4b,0xb8,0x51 } };
static const GUID kIID_IConnectionPointCont   = { 0xb196b284, 0xbab4, 0x101a, { 0xb6,0x9c,0x00,0xaa,0x00,0x34,0x1d,0x07 } };
static const GUID kIID_DWebBrowserEvents2     = { 0x34a715a0, 0x6587, 0x11d0, { 0x92,0x4a,0x00,0x20,0xaf,0xc7,0xac,0x4d } };
static const GUID kIID_IWebBrowser2           = { 0xd30c1661, 0xcdaf, 0x11d0, { 0x8a,0x3e,0x00,0xc0,0x4f,0xc9,0xe2,0x6e } };
static const GUID kCLSID_WebBrowser           = { 0x8856f961, 0x340a, 0x11d0, { 0xa9,0x6b,0x00,0xc0,0x4f,0xd7,0x05,0xa2 } };
static const GUID kIID_IContextMenu           = { 0x000214e4, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IContextMenuCB         = { 0x3409e930, 0x5a39, 0x11d1, { 0x83,0xfa,0x00,0xa0,0xc9,0x0d,0xc8,0x49 } };
static const GUID kIID_IQueryInfo             = { 0x00021500, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kSID_SRestrictionHandler    = { 0xd12f26b2, 0xd90a, 0x11d0, { 0x83,0x0d,0x00,0xaa,0x00,0x5b,0x43,0x83 } };
static const GUID kIID_IRestrict              = { 0xd12f26b1, 0xd90a, 0x11d0, { 0x83,0x0d,0x00,0xaa,0x00,0x5b,0x43,0x83 } };
static const GUID kIID_IHlinkFrame            = { 0x79eac9c5, 0xbaf9, 0x11ce, { 0x8c,0x82,0x00,0xaa,0x00,0x4b,0xa9,0x0b } };
static const GUID kIID_IInternetProtocol      = { 0x79eac9e4, 0xbaf9, 0x11ce, { 0x8c,0x82,0x00,0xaa,0x00,0x4b,0xa9,0x0b } };
static const GUID kIID_IInternetProtocolRoot  = { 0x79eac9e3, 0xbaf9, 0x11ce, { 0x8c,0x82,0x00,0xaa,0x00,0x4b,0xa9,0x0b } };
static const GUID kIID_IRandomAccessStream    = { 0x905a0fe1, 0xbc53, 0x11df, { 0x8c,0x49,0x00,0x1e,0x4f,0xc6,0x86,0xda } };
static const GUID kIID_IImageList             = { 0x46eb5926, 0x582e, 0x4017, { 0x9f,0xdf,0xe8,0x99,0x8d,0xaa,0x09,0x50 } };
static const GUID kIID_IMediaTypeClassBag     = { 0x79eac9f9, 0xbaf9, 0x11ce, { 0x8c,0x82,0x00,0xaa,0x00,0x4b,0xa9,0x76 } };

static void *g_noaccess = NULL;
static BYTE *g_guard_pair = NULL; /* 2 pages: [0..4095] RW, [4096..8191] PAGE_NOACCESS */

/* ============================================================================
 * 1. H15I-22: PathUnExpandEnvStringsW/A path-component boundary check
 * ============================================================================ */
static void test_h15i_22_path_unexpand(void)
{
    WCHAR sr[MAX_PATH] = { 0 };
    DWORD n = GetEnvironmentVariableW(L"SystemRoot", sr, MAX_PATH);
    CHECK(n > 0 && n < MAX_PATH - 32, "H15I-22: SystemRoot env present (n=%lu)", (unsigned long)n);
    if (!n) return;
    if (sr[n - 1] == L'\\') sr[--n] = 0;

    WCHAR input_bad[MAX_PATH], out_w[MAX_PATH];
    swprintf(input_bad, MAX_PATH, L"%lsOld\\file.txt", sr);
    out_w[0] = 0;
    BOOL ok = PathUnExpandEnvStringsW(input_bad, out_w, MAX_PATH);
    /* Must NOT turn C:\windowsOld\file.txt into %SystemRoot%Old\file.txt */
    CHECK(!ok || wcsncmp(out_w, L"%SystemRoot%Old", 15) != 0,
          "H15I-22: PathUnExpandEnvStringsW must not split component (got '%ls')", out_w);

    char sr_a[MAX_PATH] = { 0 }, in_a[MAX_PATH], out_a[MAX_PATH];
    WideCharToMultiByte(CP_ACP, 0, sr, -1, sr_a, MAX_PATH, NULL, NULL);
    snprintf(in_a, sizeof(in_a), "%sOld\\file.txt", sr_a);
    out_a[0] = 0;
    BOOL oka = PathUnExpandEnvStringsA(in_a, out_a, MAX_PATH);
    CHECK(!oka || strncmp(out_a, "%SystemRoot%Old", 15) != 0,
          "H15I-22: PathUnExpandEnvStringsA must not split component (got '%s')", out_a);

    /* Exact match and backslash-separated match must still unexpand to %SystemRoot% */
    WCHAR input_good[MAX_PATH];
    swprintf(input_good, MAX_PATH, L"%ls\\file.txt", sr);
    out_w[0] = 0;
    CHECK(PathUnExpandEnvStringsW(input_good, out_w, MAX_PATH) && wcscmp(out_w, L"%SystemRoot%\\file.txt") == 0,
          "H15I-22: exact subdir unexpands (got '%ls')", out_w);
    out_w[0] = 0;
    CHECK(PathUnExpandEnvStringsW(sr, out_w, MAX_PATH) && wcscmp(out_w, L"%SystemRoot%") == 0,
          "H15I-22: exact root unexpands (got '%ls')", out_w);
}

/* ============================================================================
 * 2. H15I-23: ContextMenu::InvokeCommand CMIC_MASK_UNICODE / CMINVOKECOMMANDINFOEX
 * ============================================================================ */
typedef struct {
    void **vtbl;
    LONG refs;
    UINT last_msg;
    WPARAM last_w;
    int invoked;
} MockCmCb;

static HRESULT WINAPI mock_cmcb_qi(void *self, const GUID *iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &kIID_IUnknown) || IsEqualGUID(iid, &kIID_IContextMenuCB)) {
        InterlockedIncrement(&((MockCmCb *)self)->refs);
        *out = self;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mock_cmcb_addref(void *self) { return (ULONG)InterlockedIncrement(&((MockCmCb *)self)->refs); }
static ULONG WINAPI mock_cmcb_release(void *self) { return (ULONG)InterlockedDecrement(&((MockCmCb *)self)->refs); }
static HRESULT WINAPI mock_cmcb_callback(void *self, IShellFolder *psf, HWND hwnd, IDataObject *pdtobj, UINT msg, WPARAM w, LPARAM l)
{
    (void)psf; (void)hwnd; (void)pdtobj; (void)l;
    MockCmCb *m = (MockCmCb *)self;
    if (msg == 2 /* DFM_INVOKECOMMAND */) {
        m->last_msg = msg;
        m->last_w = w;
        m->invoked++;
        return (HRESULT)0x00001440;
    }
    return E_NOTIMPL;
}
static void *g_mock_cmcb_vtbl[] = {
    (void *)mock_cmcb_qi, (void *)mock_cmcb_addref, (void *)mock_cmcb_release, (void *)mock_cmcb_callback
};

typedef struct {
    HWND hwnd;
    IUnknown *pcmcb;
    LPCITEMIDLIST pidlFolder;
    IShellFolder *psf;
    UINT cidl;
    LPCITEMIDLIST *apidl;
    IUnknown *punkAssociationInfo;
    UINT cKeys;
    const HKEY *aKeys;
} TT_DEFCONTEXTMENU;

typedef HRESULT (WINAPI *pSHCreateDefaultContextMenu)(const TT_DEFCONTEXTMENU *, REFIID, void **);

static void test_h15i_23_contextmenu_unicode(void)
{
    HMODULE sh32 = LoadLibraryA("shell32.dll");
    pSHCreateDefaultContextMenu fn = (pSHCreateDefaultContextMenu)GetProcAddress(sh32, "SHCreateDefaultContextMenu");
    CHECK(fn != NULL, "H15I-23: SHCreateDefaultContextMenu export present");
    if (!fn) return;

    IShellFolder *desk = NULL;
    HRESULT hr = SHGetDesktopFolder(&desk);
    CHECK(SUCCEEDED(hr) && desk != NULL, "H15I-23: SHGetDesktopFolder hr=0x%08lx", (unsigned long)hr);
    if (FAILED(hr) || !desk) return;

    MockCmCb cb = { g_mock_cmcb_vtbl, 1, 0, 0, 0 };
    TT_DEFCONTEXTMENU dcm;
    memset(&dcm, 0, sizeof(dcm));
    dcm.pcmcb = (IUnknown *)&cb;
    dcm.psf = desk;

    IContextMenu *cm = NULL;
    hr = fn(&dcm, &kIID_IContextMenu, (void **)&cm);
    CHECK(SUCCEEDED(hr) && cm != NULL, "H15I-23: SHCreateDefaultContextMenu hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && cm) {
        CMINVOKECOMMANDINFOEX ci;
        memset(&ci, 0, sizeof(ci));
        ci.cbSize = sizeof(ci);
        ci.fMask = CMIC_MASK_UNICODE;
        ci.lpVerb = NULL; /* must NOT be mistaken for integer ID 0 (ID_OPEN) when lpVerbW is set! */
        ci.lpVerbW = L"properties";
        ci.lpParametersW = L"--arg";
        ci.nShow = SW_SHOWNORMAL;

        hr = IContextMenu_InvokeCommand(cm, (LPCMINVOKECOMMANDINFO)&ci);
        CHECK(hr == (HRESULT)0x00001440 && cb.invoked == 1 && cb.last_w == (WPARAM)-5,
              "H15I-23: CMIC_MASK_UNICODE lpVerbW=L\"properties\" hr=0x%08lx invoked=%d w=%ld",
              (unsigned long)hr, cb.invoked, (long)(intptr_t)cb.last_w);

        /* Non-existent wide verb with lpVerb==NULL must fail with E_INVALIDARG */
        memset(&ci, 0, sizeof(ci));
        ci.cbSize = sizeof(ci);
        ci.fMask = CMIC_MASK_UNICODE;
        ci.lpVerb = NULL;
        ci.lpVerbW = L"no_such_verb_1440";
        hr = IContextMenu_InvokeCommand(cm, (LPCMINVOKECOMMANDINFO)&ci);
        CHECK(hr == E_INVALIDARG, "H15I-23: unknown lpVerbW returns E_INVALIDARG (got 0x%08lx)", (unsigned long)hr);

        IContextMenu_Release(cm);
    }
    IShellFolder_Release(desk);
}

/* ============================================================================
 * 3. H15I-14: FileStream CopyTo(NULL) & unprobed output pointers
 * ============================================================================ */
typedef HRESULT (WINAPI *pSHCreateStreamOnFileW)(LPCWSTR, DWORD, IStream **);

static void test_h15i_14_filestream(void)
{
    HMODULE shlw = LoadLibraryA("shlwapi.dll");
    pSHCreateStreamOnFileW fn = (pSHCreateStreamOnFileW)GetProcAddress(shlw, "SHCreateStreamOnFileW");
    CHECK(fn != NULL, "H15I-14: SHCreateStreamOnFileW present");
    if (!fn) return;

    WCHAR tmpdir[MAX_PATH], path[MAX_PATH];
    GetTempPathW(MAX_PATH, tmpdir);
    GetTempFileNameW(tmpdir, L"h15", 0, path);

    /* Unwritable out pointer to SHCreateStreamOnFileW */
    HRESULT hr = fn(path, STGM_READWRITE | STGM_CREATE, (IStream **)g_noaccess);
    CHECK(FAILED(hr), "H15I-14: SHCreateStreamOnFileW(noaccess out) fails cleanly hr=0x%08lx", (unsigned long)hr);

    IStream *stm = NULL;
    hr = fn(path, STGM_READWRITE | STGM_CREATE, &stm);
    CHECK(SUCCEEDED(hr) && stm != NULL, "H15I-14: create file stream hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && stm) {
        const char data[] = "hello1440";
        ULONG wr = 0;
        hr = IStream_Write(stm, data, 9, &wr);
        CHECK(SUCCEEDED(hr) && wr == 9, "H15I-14: write 9 bytes");
        LARGE_INTEGER zero = { { 0, 0 } };
        IStream_Seek(stm, zero, STREAM_SEEK_SET, NULL);

        /* CopyTo(NULL, ...) MUST return STG_E_INVALIDPOINTER, NOT S_OK */
        ULARGE_INTEGER cb = { { 9, 0 } }, rd = { { 0, 0 } }, w2 = { { 0, 0 } };
        hr = IStream_CopyTo(stm, NULL, cb, &rd, &w2);
        CHECK(hr == STG_E_INVALIDPOINTER, "H15I-14: FileStream::CopyTo(NULL) returns STG_E_INVALIDPOINTER (got 0x%08lx)", (unsigned long)hr);

        /* Unprobed out pointers */
        BYTE rbuf[16];
        hr = IStream_Read(stm, rbuf, 4, (ULONG *)g_noaccess);
        CHECK(hr == STG_E_INVALIDPOINTER, "H15I-14: FileStream::Read(noaccess got) hr=0x%08lx", (unsigned long)hr);
        hr = IStream_Write(stm, data, 4, (ULONG *)g_noaccess);
        CHECK(hr == STG_E_INVALIDPOINTER, "H15I-14: FileStream::Write(noaccess put) hr=0x%08lx", (unsigned long)hr);
        hr = IStream_Seek(stm, zero, STREAM_SEEK_SET, (ULARGE_INTEGER *)g_noaccess);
        CHECK(hr == STG_E_INVALIDPOINTER, "H15I-14: FileStream::Seek(noaccess newpos) hr=0x%08lx", (unsigned long)hr);
        hr = IStream_Stat(stm, (STATSTG *)g_noaccess, STATFLAG_NONAME);
        CHECK(hr == STG_E_INVALIDPOINTER, "H15I-14: FileStream::Stat(noaccess st) hr=0x%08lx", (unsigned long)hr);
        hr = IStream_Clone(stm, (IStream **)g_noaccess);
        CHECK(hr == STG_E_INVALIDPOINTER, "H15I-14: FileStream::Clone(noaccess out) hr=0x%08lx", (unsigned long)hr);

        IStream_Release(stm);
    }
    DeleteFileW(path);
}

/* ============================================================================
 * 4. H15I-17: ieframe query_ambient VARIANT leak & GoBack SEH unwind
 * ============================================================================ */
typedef struct {
    void **vtbl;
    LONG refs;
} CountedUnk;

static HRESULT WINAPI cunk_qi(void *s, const GUID *iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &kIID_IUnknown)) {
        InterlockedIncrement(&((CountedUnk *)s)->refs);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI cunk_addref(void *s) { return (ULONG)InterlockedIncrement(&((CountedUnk *)s)->refs); }
static ULONG WINAPI cunk_release(void *s) { return (ULONG)InterlockedDecrement(&((CountedUnk *)s)->refs); }
static void *g_cunk_vtbl[] = { (void *)cunk_qi, (void *)cunk_addref, (void *)cunk_release };

typedef struct {
    void **vtbl;
    LONG refs;
    CountedUnk *ua_obj;
    CountedUnk *silent_obj;
    int ua_calls;
    int silent_calls;
} AmbientSite;

static HRESULT WINAPI amb_qi(void *s, const GUID *iid, void **out);
static ULONG WINAPI amb_addref(void *s) { return (ULONG)InterlockedIncrement(&((AmbientSite *)s)->refs); }
static ULONG WINAPI amb_release(void *s) { return (ULONG)InterlockedDecrement(&((AmbientSite *)s)->refs); }
/* IOleClientSite slots 3..8 */
static HRESULT WINAPI amb_stub0(void *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI amb_stub1(void *s, void *a) { (void)s; (void)a; return E_NOTIMPL; }
static HRESULT WINAPI amb_stub3(void *s, DWORD a, DWORD b, void *c) { (void)s; (void)a; (void)b; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI amb_stub_bool(void *s, BOOL a) { (void)s; (void)a; return S_OK; }

typedef struct {
    void **vtbl;
    AmbientSite *owner;
} AmbientDisp;

static HRESULT WINAPI adisp_qi(void *s, const GUID *iid, void **out)
{
    return amb_qi(((AmbientDisp *)s)->owner, iid, out);
}
static ULONG WINAPI adisp_addref(void *s) { return amb_addref(((AmbientDisp *)s)->owner); }
static ULONG WINAPI adisp_release(void *s) { return amb_release(((AmbientDisp *)s)->owner); }
static HRESULT WINAPI adisp_gtic(void *s, UINT *p) { (void)s; if (p) *p = 0; return E_NOTIMPL; }
static HRESULT WINAPI adisp_gti(void *s, UINT i, LCID l, void **p) { (void)s; (void)i; (void)l; if (p) *p = NULL; return E_NOTIMPL; }
static HRESULT WINAPI adisp_gid(void *s, const GUID *r, LPOLESTR *n, UINT c, LCID l, DISPID *d)
{ (void)s; (void)r; (void)n; (void)c; (void)l; (void)d; return E_NOTIMPL; }
static HRESULT WINAPI adisp_invoke(void *s, DISPID id, const GUID *riid, LCID lcid, WORD flags,
                                   DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *ae)
{
    (void)riid; (void)lcid; (void)flags; (void)dp; (void)ei; (void)ae;
    AmbientSite *o = ((AmbientDisp *)s)->owner;
    if (!res) return S_OK;
    VariantInit(res);
    if (id == -5513 /* DISPID_AMBIENT_USERAGENT */ && o->ua_obj) {
        o->ua_calls++;
        InterlockedIncrement(&o->ua_obj->refs);
        res->vt = VT_UNKNOWN;
        res->punkVal = (IUnknown *)o->ua_obj;
        return S_OK;
    }
    if (id == -5502 /* DISPID_AMBIENT_SILENT */ && o->silent_obj) {
        o->silent_calls++;
        InterlockedIncrement(&o->silent_obj->refs);
        res->vt = VT_UNKNOWN; /* non-VT_BOOL owned variant! */
        res->punkVal = (IUnknown *)o->silent_obj;
        return S_OK;
    }
    return DISP_E_MEMBERNOTFOUND;
}
static void *g_adisp_vtbl[] = {
    (void *)adisp_qi, (void *)adisp_addref, (void *)adisp_release,
    (void *)adisp_gtic, (void *)adisp_gti, (void *)adisp_gid, (void *)adisp_invoke
};
static void *g_asite_vtbl[] = {
    (void *)amb_qi, (void *)amb_addref, (void *)amb_release,
    (void *)amb_stub0, (void *)amb_stub3, (void *)amb_stub1, (void *)amb_stub0, (void *)amb_stub_bool, (void *)amb_stub0
};
static AmbientDisp g_adisp = { g_adisp_vtbl, NULL };
static HRESULT WINAPI amb_qi(void *s, const GUID *iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &kIID_IUnknown) || IsEqualGUID(iid, &kIID_IOleClientSite)) {
        InterlockedIncrement(&((AmbientSite *)s)->refs);
        *out = s;
        return S_OK;
    }
    if (IsEqualGUID(iid, &kIID_IDispatch)) {
        InterlockedIncrement(&((AmbientSite *)s)->refs);
        g_adisp.owner = (AmbientSite *)s;
        *out = &g_adisp;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}

/* DWebBrowserEvents2 sink that raises SEH exception on BeforeNavigate2 when armed */
typedef struct {
    void **vtbl;
    LONG refs;
    int throw_on_bn2;
    int bn2_calls;
} NavEventSink;

static HRESULT WINAPI ev_qi(void *s, const GUID *iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &kIID_IUnknown) || IsEqualGUID(iid, &kIID_IDispatch) || IsEqualGUID(iid, &kIID_DWebBrowserEvents2)) {
        InterlockedIncrement(&((NavEventSink *)s)->refs);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI ev_addref(void *s) { return (ULONG)InterlockedIncrement(&((NavEventSink *)s)->refs); }
static ULONG WINAPI ev_release(void *s) { return (ULONG)InterlockedDecrement(&((NavEventSink *)s)->refs); }
static HRESULT WINAPI ev_invoke(void *s, DISPID id, const GUID *riid, LCID lcid, WORD flags,
                                DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *ae)
{
    (void)riid; (void)lcid; (void)flags; (void)dp; (void)res; (void)ei; (void)ae;
    NavEventSink *sink = (NavEventSink *)s;
    if (id == 250 /* DISPID_BEFORENAVIGATE2 */) {
        sink->bn2_calls++;
        if (sink->throw_on_bn2) RaiseException(TEST_EXC, 0, 0, NULL);
    }
    return S_OK;
}
static void *g_ev_vtbl[] = {
    (void *)ev_qi, (void *)ev_addref, (void *)ev_release,
    (void *)adisp_gtic, (void *)adisp_gti, (void *)adisp_gid, (void *)ev_invoke
};

/* Minimal IWebBrowser2 vtable call helpers */
typedef HRESULT (WINAPI *wb_goback_fn)(void *);
typedef HRESULT (WINAPI *wb_nav_fn)(void *, BSTR, VARIANT *, VARIANT *, VARIANT *, VARIANT *);
typedef HRESULT (WINAPI *ole_setsite_fn)(void *, void *);
typedef HRESULT (WINAPI *olectl_amb_fn)(void *, DISPID);
typedef HRESULT (WINAPI *cpc_find_fn)(void *, const GUID *, void **);
typedef HRESULT (WINAPI *cp_advise_fn)(void *, IUnknown *, DWORD *);
typedef HRESULT (WINAPI *cp_unadvise_fn)(void *, DWORD);

static void call_goback_cb(void *arg)
{
    void **vt = *(void ***)arg;
    ((wb_goback_fn)vt[7])(arg); /* IWebBrowser2::GoBack is slot 7 */
}

static void pump_msgs(int max_iters)
{
    MSG msg;
    for (int i = 0; i < max_iters; i++) {
        if (!PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) break;
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
}

static void test_h15i_1_and_17_ieframe(void)
{
    IUnknown *wb_unk = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_WebBrowser, NULL, CLSCTX_INPROC_SERVER, &kIID_IUnknown, (void **)&wb_unk);
    CHECK(SUCCEEDED(hr) && wb_unk != NULL, "H15I-1/17: CoCreateInstance(WebBrowser) hr=0x%08lx", (unsigned long)hr);
    if (FAILED(hr) || !wb_unk) return;

    /* H15I-17 part 1: query_ambient VARIANT leak (both res_out==NULL and res_out!=NULL) */
    CountedUnk ua_obj = { g_cunk_vtbl, 1 };
    CountedUnk sil_obj = { g_cunk_vtbl, 1 };
    AmbientSite site = { g_asite_vtbl, 1, &ua_obj, &sil_obj, 0, 0 };

    void *ole = NULL, *ctl = NULL, *wb2 = NULL;
    hr = IUnknown_QueryInterface(wb_unk, &kIID_IOleObject, &ole);
    CHECK(SUCCEEDED(hr) && ole, "H15I-17: QI IOleObject");
    if (ole) {
        ((ole_setsite_fn)(*(void ***)ole)[3])(ole, &site); /* SetClientSite */
    }
    hr = IUnknown_QueryInterface(wb_unk, &kIID_IOleControl, &ctl);
    if (ctl) {
        ((olectl_amb_fn)(*(void ***)ctl)[6])(ctl, -5502 /* DISPID_AMBIENT_SILENT */);
        CHECK(site.silent_calls >= 1 && sil_obj.refs == 1,
              "H15I-17: OnAmbientPropertyChange clears non-VT_BOOL VARIANT (calls=%d refs=%ld)",
              site.silent_calls, (long)sil_obj.refs);
        IUnknown_Release((IUnknown *)ctl);
    }
    hr = IUnknown_QueryInterface(wb_unk, &kIID_IWebBrowser2, &wb2);
    CHECK(SUCCEEDED(hr) && wb2, "H15I-17: QI IWebBrowser2");
    if (wb2) {
        BSTR u1 = SysAllocString(L"about:blank");
        BSTR u2 = SysAllocString(L"about:h15page2");
        ((wb_nav_fn)(*(void ***)wb2)[11])(wb2, u1, NULL, NULL, NULL, NULL); /* Navigate */
        CHECK(site.ua_calls >= 1 && ua_obj.refs == 1,
              "H15I-17: query_ambient(res_out=NULL) clears BSTR/IUnknown VARIANT (calls=%d refs=%ld)",
              site.ua_calls, (long)ua_obj.refs);
        pump_msgs(32);
        ((wb_nav_fn)(*(void ***)wb2)[11])(wb2, u2, NULL, NULL, NULL, NULL);
        pump_msgs(32);

        /* H15I-17 part 2: GoBack SEH unwind must restore history_pos_ & nav_pending_ */
        void *cpc = NULL, *cp = NULL;
        DWORD cookie = 0;
        NavEventSink sink = { g_ev_vtbl, 1, 1, 0 };
        if (SUCCEEDED(IUnknown_QueryInterface(wb_unk, &kIID_IConnectionPointCont, &cpc)) && cpc) {
            if (SUCCEEDED(((cpc_find_fn)(*(void ***)cpc)[4])(cpc, &kIID_DWebBrowserEvents2, &cp)) && cp) {
                ((cp_advise_fn)(*(void ***)cp)[5])(cp, (IUnknown *)&sink, &cookie);
            }
            IUnknown_Release((IUnknown *)cpc);
        }
        struct seh_node sn = { 0 };
        int caught = seh_call(call_goback_cb, wb2, &sn);
        CHECK(caught == 1 && sn.code == TEST_EXC,
              "H15I-17: GoBack SEH caught=%d code=0x%08lx bn2=%d", caught, (unsigned long)sn.code, sink.bn2_calls);

        /* Now disarm throw and call GoBack again: if history_pos_ was restored, it succeeds! */
        sink.throw_on_bn2 = 0;
        hr = ((wb_goback_fn)(*(void ***)wb2)[7])(wb2);
        CHECK(SUCCEEDED(hr), "H15I-17: GoBack after SEH unwind succeeds (hr=0x%08lx)", (unsigned long)hr);

        if (cp) {
            if (cookie) ((cp_unadvise_fn)(*(void ***)cp)[6])(cp, cookie);
            IUnknown_Release((IUnknown *)cp);
        }
        SysFreeString(u1);
        SysFreeString(u2);
        IUnknown_Release((IUnknown *)wb2);
    }
    if (ole) {
        ((ole_setsite_fn)(*(void ***)ole)[3])(ole, NULL);
        IUnknown_Release((IUnknown *)ole);
    }

    /* H15I-1: ClassTypeInfo::ReleaseTypeAttr forged stack ptr + double-free */
    void *pci = NULL;
    hr = IUnknown_QueryInterface(wb_unk, &kIID_IProvideClassInfo2, &pci);
    CHECK(SUCCEEDED(hr) && pci, "H15I-1: QI IProvideClassInfo2 hr=0x%08lx", (unsigned long)hr);
    if (pci) {
        typedef HRESULT (WINAPI *gci_fn)(void *, ITypeInfo **);
        ITypeInfo *ti = NULL;
        hr = ((gci_fn)(*(void ***)pci)[3])(pci, &ti);
        CHECK(SUCCEEDED(hr) && ti, "H15I-1: GetClassInfo hr=0x%08lx", (unsigned long)hr);
        if (ti) {
            TYPEATTR *ta = NULL;
            hr = ITypeInfo_GetTypeAttr(ti, &ta);
            CHECK(SUCCEEDED(hr) && ta, "H15I-1: GetTypeAttr hr=0x%08lx", (unsigned long)hr);
            /* Forged stack pointer must be safely ignored */
            TYPEATTR fake_stack;
            memset(&fake_stack, 0xAB, sizeof(fake_stack));
            ITypeInfo_ReleaseTypeAttr(ti, &fake_stack);
            /* Double-free must be safely ignored */
            if (ta) {
                ITypeInfo_ReleaseTypeAttr(ti, ta);
                ITypeInfo_ReleaseTypeAttr(ti, ta);
            }
            CHECK(1, "H15I-1: ReleaseTypeAttr survived forged stack ptr + double-free");
            ITypeInfo_Release(ti);
        }
        IUnknown_Release((IUnknown *)pci);
    }
    IUnknown_Release(wb_unk);
}

/* ============================================================================
 * 5. H15I-18: SEH unwind leaks in shlwapi_com.cpp and shlwapi_ext.cpp
 * ============================================================================ */
typedef struct {
    void **vtbl;
    LONG refs;
    int throw_on_call;
} MockRestrict;

static HRESULT WINAPI mres_qi(void *s, const GUID *iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &kIID_IUnknown) || IsEqualGUID(iid, &kIID_IRestrict)) {
        InterlockedIncrement(&((MockRestrict *)s)->refs);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mres_addref(void *s) { return (ULONG)InterlockedIncrement(&((MockRestrict *)s)->refs); }
static ULONG WINAPI mres_release(void *s) { return (ULONG)InterlockedDecrement(&((MockRestrict *)s)->refs); }
static HRESULT WINAPI mres_isrestricted(void *s, const GUID *id, DWORD act, VARIANT *args, DWORD *res)
{
    (void)id; (void)act; (void)args; (void)res;
    if (((MockRestrict *)s)->throw_on_call) RaiseException(TEST_EXC, 0, 0, NULL);
    return S_OK;
}
static void *g_mres_vtbl[] = { (void *)mres_qi, (void *)mres_addref, (void *)mres_release, (void *)mres_isrestricted };

typedef struct {
    void **vtbl;
    LONG refs;
    MockRestrict *r;
    int throw_on_release;
} MockSp;

static HRESULT WINAPI msp_qi(void *s, const GUID *iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &kIID_IUnknown) || IsEqualGUID(iid, &kIID_IServiceProvider)) {
        InterlockedIncrement(&((MockSp *)s)->refs);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI msp_addref(void *s) { return (ULONG)InterlockedIncrement(&((MockSp *)s)->refs); }
static ULONG WINAPI msp_release(void *s)
{
    MockSp *m = (MockSp *)s;
    ULONG r = (ULONG)InterlockedDecrement(&m->refs);
    if (m->throw_on_release) RaiseException(TEST_EXC, 0, 0, NULL);
    return r;
}
static HRESULT WINAPI msp_qs(void *s, const GUID *svc, const GUID *iid, void **out)
{
    (void)svc; (void)iid;
    MockRestrict *r = ((MockSp *)s)->r;
    InterlockedIncrement(&r->refs);
    *out = r;
    return S_OK;
}
static void *g_msp_vtbl[] = { (void *)msp_qi, (void *)msp_addref, (void *)msp_release, (void *)msp_qs };

typedef HRESULT (WINAPI *pIUnknown_HandleIRestrict)(IUnknown *, const GUID *, DWORD, VARIANT *, DWORD *);
typedef HRESULT (WINAPI *pSHIsExpandableFolder)(void *, const void *);
typedef HRESULT (WINAPI *pSHInvokeCommand)(HWND, void *, const void *, const char *);
typedef UINT (WINAPI *pZoneComputePaneSize)(HWND);

static pIUnknown_HandleIRestrict g_fn_restrict = NULL;
static void call_restrict_cb(void *arg)
{
    DWORD res = 0;
    g_fn_restrict((IUnknown *)arg, &kSID_SRestrictionHandler, 1, NULL, &res);
}

/* Mock IQueryInfo & IContextMenu & IShellFolder for SHIsExpandableFolder / SHInvokeCommand */
typedef struct { void **vtbl; LONG refs; } MockThrowObj;
static HRESULT WINAPI mto_qi(void *s, const GUID *iid, void **out)
{ (void)s; (void)iid; if (out) *out = NULL; return E_NOINTERFACE; }
static ULONG WINAPI mto_addref(void *s) { return (ULONG)InterlockedIncrement(&((MockThrowObj *)s)->refs); }
static ULONG WINAPI mto_release(void *s) { return (ULONG)InterlockedDecrement(&((MockThrowObj *)s)->refs); }
static HRESULT WINAPI mto_throw_slot3(void *s, void *a, UINT b, UINT c, UINT d, UINT e)
{ (void)s; (void)a; (void)b; (void)c; (void)d; (void)e; RaiseException(TEST_EXC, 0, 0, NULL); return E_FAIL; }
static HRESULT WINAPI mto_throw_slot4(void *s, void *a)
{ (void)s; (void)a; RaiseException(TEST_EXC, 0, 0, NULL); return E_FAIL; }
static void *g_mqi_vtbl[] = { (void *)mto_qi, (void *)mto_addref, (void *)mto_release, (void *)mto_throw_slot4, (void *)mto_throw_slot4 };
static void *g_mcm_vtbl[] = { (void *)mto_qi, (void *)mto_addref, (void *)mto_release, (void *)mto_throw_slot3, (void *)mto_throw_slot4 };

typedef struct { void **vtbl; LONG refs; MockThrowObj *ui_obj; } MockFolder;
static HRESULT WINAPI mf_stub(void *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI mf_getui(void *s, HWND hw, UINT c, const void *p, const GUID *iid, UINT *r, void **out)
{
    (void)hw; (void)c; (void)p; (void)iid; (void)r;
    MockThrowObj *o = ((MockFolder *)s)->ui_obj;
    InterlockedIncrement(&o->refs);
    *out = o;
    return S_OK;
}
static void *g_mf_vtbl[] = {
    (void *)mto_qi, (void *)mto_addref, (void *)mto_release,
    (void *)mf_stub, (void *)mf_stub, (void *)mf_stub, (void *)mf_stub, (void *)mf_stub, (void *)mf_stub, (void *)mf_stub,
    (void *)mf_getui
};

static pSHIsExpandableFolder g_fn_exp = NULL;
static pSHInvokeCommand g_fn_inv = NULL;
static pZoneComputePaneSize g_fn_zone = NULL;
static void call_exp_cb(void *arg) { WORD pidl = 0; g_fn_exp(arg, &pidl); }
static void call_inv_cb(void *arg) { WORD pidl = 0; g_fn_inv(NULL, arg, &pidl, "open"); }
static void call_zone_cb(void *arg) { g_fn_zone((HWND)arg); }

static LRESULT CALLBACK zone_throw_wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_GETFONT) RaiseException(TEST_EXC, 0, 0, NULL);
    return DefWindowProcW(hwnd, msg, wp, lp);
}

static void test_h15i_18_seh_leaks(void)
{
    HMODULE shlw = LoadLibraryA("shlwapi.dll");
    g_fn_restrict = (pIUnknown_HandleIRestrict)GetProcAddress(shlw, (LPCSTR)(ULONG_PTR)190);
    g_fn_exp      = (pSHIsExpandableFolder)GetProcAddress(shlw, (LPCSTR)(ULONG_PTR)195);
    g_fn_inv      = (pSHInvokeCommand)GetProcAddress(shlw, (LPCSTR)(ULONG_PTR)363);
    g_fn_zone     = (pZoneComputePaneSize)GetProcAddress(shlw, "ZoneComputePaneSize");
    CHECK(g_fn_restrict && g_fn_exp && g_fn_inv && g_fn_zone,
          "H15I-18: shlwapi exports present (%p %p %p %p)",
          (void *)g_fn_restrict, (void *)g_fn_exp, (void *)g_fn_inv, (void *)g_fn_zone);

    if (g_fn_restrict) {
        MockRestrict mr = { g_mres_vtbl, 1, 1 };
        MockSp msp = { g_msp_vtbl, 1, &mr, 0 };
        struct seh_node sn = { 0 };
        int caught = seh_call(call_restrict_cb, &msp, &sn);
        CHECK(caught == 1 && msp.refs == 1 && mr.refs == 1,
              "H15I-18: IUnknown_HandleIRestrict SEH no ref leak (caught=%d sp=%ld r=%ld)",
              caught, (long)msp.refs, (long)mr.refs);

        /* Review #2: sp->Release() throws SEH after QueryService returned r -> r must not leak! */
        mr.throw_on_call = 0;
        msp.throw_on_release = 1;
        sn.code = 0;
        caught = seh_call(call_restrict_cb, &msp, &sn);
        CHECK(caught == 1 && msp.refs == 1 && mr.refs == 1,
              "H15I-18 rev#2: IUnknown_HandleIRestrict sp->Release SEH releases r (caught=%d sp=%ld r=%ld)",
              caught, (long)msp.refs, (long)mr.refs);
    }
    if (g_fn_exp) {
        MockThrowObj mqi = { g_mqi_vtbl, 1 };
        MockFolder mf = { g_mf_vtbl, 1, &mqi };
        struct seh_node sn = { 0 };
        int caught = seh_call(call_exp_cb, &mf, &sn);
        CHECK(caught == 1 && mqi.refs == 1,
              "H15I-18: SHIsExpandableFolder SEH no ref leak (caught=%d qi=%ld)", caught, (long)mqi.refs);
    }
    if (g_fn_inv) {
        MockThrowObj mcm = { g_mcm_vtbl, 1 };
        MockFolder mf = { g_mf_vtbl, 1, &mcm };
        struct seh_node sn = { 0 };
        int caught = seh_call(call_inv_cb, &mf, &sn);
        CHECK(caught == 1 && mcm.refs == 1,
              "H15I-18: SHInvokeCommand SEH no ref leak (caught=%d cm=%ld)", caught, (long)mcm.refs);
    }
    if (g_fn_zone) {
        WNDCLASSW wc;
        memset(&wc, 0, sizeof(wc));
        wc.lpfnWndProc = zone_throw_wndproc;
        wc.lpszClassName = L"H15ZoneThrowCls";
        RegisterClassW(&wc);
        HWND hw = CreateWindowExW(0, L"H15ZoneThrowCls", L"", WS_OVERLAPPED, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
        if (hw) {
            /* Warm up once */
            struct seh_node sn0 = { 0 };
            seh_call(call_zone_cb, hw, &sn0);
            DWORD gdi0 = GetGuiResources(GetCurrentProcess(), GR_GDIOBJECTS);
            for (int i = 0; i < 8; i++) {
                struct seh_node sn = { 0 };
                int caught = seh_call(call_zone_cb, hw, &sn);
                CHECK(caught == 1 && sn.code == TEST_EXC, "H15I-18: ZoneComputePaneSize SEH #%d", i);
            }
            DWORD gdi1 = GetGuiResources(GetCurrentProcess(), GR_GDIOBJECTS);
            CHECK(gdi1 <= gdi0, "H15I-18: ZoneComputePaneSize WM_GETFONT SEH does not leak HDC (before=%lu after=%lu)",
                  (unsigned long)gdi0, (unsigned long)gdi1);
            DestroyWindow(hw);
        }
    }
}

/* ============================================================================
 * 6. H15I-3: AccEnumVariantTearOff::Next UAF + SEH ref leak
 * ============================================================================ */
static IEnumVARIANT *g_acc_enum = NULL;
static CountedUnk g_acc_child_disp = { g_cunk_vtbl, 1 };
static HWND g_acc_child0 = NULL, g_acc_child1 = NULL;
static int g_acc_do_longjmp = 0;
static jmp_buf g_acc_jb;
typedef LRESULT (WINAPI *pLresultFromObject)(REFIID, WPARAM, LPUNKNOWN);
typedef HRESULT (WINAPI *pAccessibleObjectFromWindow)(HWND, DWORD, REFIID, void **);
static pLresultFromObject g_lres_from_obj = NULL;

static LRESULT CALLBACK acc_child_wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_GETOBJECT && (DWORD)lp == (DWORD)OBJID_WINDOW) {
        if (hwnd == g_acc_child0 && g_lres_from_obj) {
            return g_lres_from_obj(&kIID_IDispatch, wp, (IUnknown *)&g_acc_child_disp);
        }
        if (hwnd == g_acc_child1) {
            if (g_acc_enum) {
                IEnumVARIANT *e = g_acc_enum;
                g_acc_enum = NULL;
                IEnumVARIANT_Release(e); /* drop caller's last ref on owner! */
            }
            if (g_acc_do_longjmp) longjmp(g_acc_jb, 1);
            return 0;
        }
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

static void test_h15i_3_acc_enum(void)
{
    HMODULE oa = LoadLibraryA("oleacc.dll");
    g_lres_from_obj = (pLresultFromObject)GetProcAddress(oa, "LresultFromObject");
    pAccessibleObjectFromWindow aofw = (pAccessibleObjectFromWindow)GetProcAddress(oa, "AccessibleObjectFromWindow");
    CHECK(g_lres_from_obj && aofw, "H15I-3: oleacc exports present");
    if (!g_lres_from_obj || !aofw) return;

    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = acc_child_wndproc;
    wc.lpszClassName = L"H15AccCls";
    RegisterClassW(&wc);
    HWND parent = CreateWindowExW(0, L"H15AccCls", L"P", WS_OVERLAPPED, 0, 0, 100, 100, NULL, NULL, NULL, NULL);
    g_acc_child0 = CreateWindowExW(0, L"H15AccCls", L"C0", WS_CHILD, 0, 0, 20, 20, parent, NULL, NULL, NULL);
    g_acc_child1 = CreateWindowExW(0, L"H15AccCls", L"C1", WS_CHILD, 20, 0, 20, 20, parent, NULL, NULL, NULL);

    /* Case A: re-entrant Release on child 1 without unwind (owner must stay pinned -> no UAF) */
    IUnknown *acc = NULL;
    HRESULT hr = aofw(parent, OBJID_CLIENT, &kIID_IAccessible, (void **)&acc);
    CHECK(SUCCEEDED(hr) && acc, "H15I-3: AccessibleObjectFromWindow hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && acc) {
        IEnumVARIANT *ev = NULL;
        hr = IUnknown_QueryInterface(acc, &kIID_IEnumVARIANT, (void **)&ev);
        IUnknown_Release(acc); /* only ev holds a ref now */
        CHECK(SUCCEEDED(hr) && ev, "H15I-3: QI IEnumVARIANT hr=0x%08lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && ev) {
            g_acc_enum = ev;
            g_acc_do_longjmp = 0;
            g_acc_child_disp.refs = 1;
            VARIANT vars[2];
            memset(vars, 0, sizeof(vars));
            ULONG fetched = 0;
            hr = IEnumVARIANT_Next(ev, 2, vars, &fetched);
            CHECK(g_acc_enum == NULL && fetched >= 1,
                  "H15I-3: re-entrant Release survived cleanly (hr=0x%08lx fetched=%lu)", (unsigned long)hr, (unsigned long)fetched);
            for (ULONG i = 0; i < fetched; i++) VariantClear(&vars[i]);
            CHECK(g_acc_child_disp.refs == 1, "H15I-3: child0 ref balanced after normal Next (refs=%ld)", (long)g_acc_child_disp.refs);
            if (g_acc_enum) { IEnumVARIANT_Release(g_acc_enum); g_acc_enum = NULL; }
        }
    }

    /* Case B: re-entrant Release + longjmp unwind on child 1 (staged child0 IDispatch must be released!) */
    acc = NULL;
    hr = aofw(parent, OBJID_CLIENT, &kIID_IAccessible, (void **)&acc);
    if (SUCCEEDED(hr) && acc) {
        IEnumVARIANT *ev = NULL;
        hr = IUnknown_QueryInterface(acc, &kIID_IEnumVARIANT, (void **)&ev);
        IUnknown_Release(acc);
        if (SUCCEEDED(hr) && ev) {
            g_acc_enum = ev;
            g_acc_do_longjmp = 1;
            g_acc_child_disp.refs = 1;
            int jumped = 0;
            if (setjmp(g_acc_jb) == 0) {
                VARIANT vars[2];
                memset(vars, 0, sizeof(vars));
                ULONG fetched = 0;
                IEnumVARIANT_Next(ev, 2, vars, &fetched);
            } else {
                jumped = 1;
            }
            g_acc_do_longjmp = 0;
            /* Trigger any deferred unwind cleanup if longjmp didn't run RtlUnwind */
            CHECK(jumped == 1 && g_acc_enum == NULL, "H15I-3: longjmp unwind caught=%d", jumped);
            CHECK(g_acc_child_disp.refs == 1,
                  "H15I-3: staged child0 IDispatch released on unwind (refs=%ld)", (long)g_acc_child_disp.refs);
            if (g_acc_enum) { IEnumVARIANT_Release(g_acc_enum); g_acc_enum = NULL; }
        }
    }
    DestroyWindow(parent);
}

/* ============================================================================
 * 7. H15I-11 (SEH part) & H15I-19: urlmon SEH leaks + BindProtocolObj sniff Read
 * ============================================================================ */
typedef struct { void **vtbl; LONG refs; } MockHlinkFrame;
static HRESULT WINAPI mhf_qi(void *s, const GUID *iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &kIID_IUnknown) || IsEqualGUID(iid, &kIID_IHlinkFrame)) {
        InterlockedIncrement(&((MockHlinkFrame *)s)->refs);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mhf_addref(void *s) { return (ULONG)InterlockedIncrement(&((MockHlinkFrame *)s)->refs); }
static ULONG WINAPI mhf_release(void *s) { return (ULONG)InterlockedDecrement(&((MockHlinkFrame *)s)->refs); }
static HRESULT WINAPI mhf_stub(void *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI mhf_nav(void *s, DWORD f, IBindCtx *bc, IBindStatusCallback *bsc, void *hl)
{ (void)s; (void)f; (void)bc; (void)bsc; (void)hl; RaiseException(TEST_EXC, 0, 0, NULL); return E_FAIL; }
static void *g_mhf_vtbl[] = {
    (void *)mhf_qi, (void *)mhf_addref, (void *)mhf_release,
    (void *)mhf_stub, (void *)mhf_stub, (void *)mhf_nav
};

typedef HRESULT (WINAPI *pHlinkSimpleNavigateToMoniker)(IMoniker *, LPCWSTR, LPCWSTR, IUnknown *, IBindCtx *, IBindStatusCallback *, DWORD, DWORD);
static pHlinkSimpleNavigateToMoniker g_fn_hlink = NULL;
static void call_hlink_cb(void *arg)
{
    g_fn_hlink(NULL, L"#loc", NULL, (IUnknown *)arg, NULL, NULL, 0, 0);
}

/* Custom IBindCtx + IMediaTypeClassBag for FindMediaTypeClass SEH leak */
typedef struct { void **vtbl; LONG refs; } MockBag;
static HRESULT WINAPI mbag_qi(void *s, const GUID *iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &kIID_IUnknown) || IsEqualGUID(iid, &kIID_IMediaTypeClassBag)) {
        InterlockedIncrement(&((MockBag *)s)->refs);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static HRESULT WINAPI mbag_getcls(void *s, const char *m, GUID *g)
{ (void)s; (void)m; (void)g; RaiseException(TEST_EXC, 0, 0, NULL); return E_FAIL; }
static void *g_mbag_vtbl[] = { (void *)mbag_qi, (void *)mhf_addref, (void *)mhf_release, (void *)mhf_stub, (void *)mbag_getcls };

typedef struct { void **vtbl; LONG refs; MockBag *bag; } MockBc;
static HRESULT WINAPI mbc_getparam(void *s, LPOLESTR key, IUnknown **out)
{
    (void)key;
    MockBag *b = ((MockBc *)s)->bag;
    InterlockedIncrement(&b->refs);
    *out = (IUnknown *)b;
    return S_OK;
}
static void *g_mbc_vtbl[] = {
    (void *)mto_qi, (void *)mto_addref, (void *)mto_release,
    (void *)mhf_stub, (void *)mhf_stub, (void *)mhf_stub, (void *)mhf_stub,
    (void *)mhf_stub, (void *)mhf_stub, (void *)mhf_stub,
    (void *)mbc_getparam, (void *)mhf_stub, (void *)mhf_stub
};

typedef HRESULT (WINAPI *pFindMediaTypeClass)(IBindCtx *, LPCSTR, CLSID *, DWORD);
static pFindMediaTypeClass g_fn_fmtc = NULL;
static void call_fmtc_cb(void *arg)
{
    CLSID clsid;
    g_fn_fmtc((IBindCtx *)arg, "text/x-h15", &clsid, 0);
}

/* H15I-19: Custom protocol + BindProtocolObj sniff Read & ReportData SEH */
typedef struct {
    void **vtbl;
    LONG refs;
    IInternetProtocol *bp;
    int read_calls;
    BYTE reent_out[8];
    ULONG reent_got;
    HRESULT reent_hr;
} MockSniffProto;

static HRESULT WINAPI msp2_qi(void *s, const GUID *iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &kIID_IUnknown) || IsEqualGUID(iid, &kIID_IInternetProtocol) || IsEqualGUID(iid, &kIID_IInternetProtocolRoot)) {
        InterlockedIncrement(&((MockSniffProto *)s)->refs);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI msp2_addref(void *s) { return (ULONG)InterlockedIncrement(&((MockSniffProto *)s)->refs); }
static ULONG WINAPI msp2_release(void *s) { return (ULONG)InterlockedDecrement(&((MockSniffProto *)s)->refs); }
static HRESULT WINAPI msp2_start(void *s, LPCWSTR url, IInternetProtocolSink *sink, IInternetBindInfo *bi, DWORD grf, HANDLE_PTR res)
{
    (void)s; (void)url; (void)bi; (void)grf; (void)res;
    /* Report unverified MIME type then data -> triggers sniffing (in_sniff_read_++) */
    IInternetProtocolSink_ReportProgress(sink, 13 /* BINDSTATUS_MIMETYPEAVAILABLE */, L"text/plain");
    IInternetProtocolSink_ReportData(sink, BSCF_FIRSTDATANOTIFICATION | BSCF_LASTDATANOTIFICATION, 16, 16);
    IInternetProtocolSink_ReportResult(sink, S_OK, 0, NULL);
    return S_OK;
}
static HRESULT WINAPI msp2_ok(void *s, DWORD a) { (void)s; (void)a; return S_OK; }
static HRESULT WINAPI msp2_abort(void *s, HRESULT a, DWORD b) { (void)s; (void)a; (void)b; return S_OK; }
static HRESULT WINAPI msp2_cont(void *s, void *a) { (void)s; (void)a; return S_OK; }
static HRESULT WINAPI msp2_read(void *s, void *pv, ULONG cb, ULONG *pcbRead)
{
    MockSniffProto *p = (MockSniffProto *)s;
    p->read_calls++;
    if (p->read_calls == 1 && p->bp) {
        /* Re-entrantly call bp->Read while in_sniff_read_ > 0! */
        memset(p->reent_out, 0xCC, sizeof(p->reent_out));
        p->reent_got = 99;
        p->reent_hr = IInternetProtocol_Read(p->bp, p->reent_out, 4, &p->reent_got);
        const char *tail = "EFGH";
        ULONG n = cb < 4 ? cb : 4;
        memcpy(pv, tail, n);
        if (pcbRead) *pcbRead = n;
        return S_FALSE;
    }
    const char *src = "ABCD1234";
    ULONG n = cb < 8 ? cb : 8;
    memcpy(pv, src, n);
    if (pcbRead) *pcbRead = n;
    return S_OK;
}
static HRESULT WINAPI msp2_seek(void *s, LARGE_INTEGER a, DWORD b, ULARGE_INTEGER *c) { (void)s; (void)a; (void)b; (void)c; return E_NOTIMPL; }
static void *g_msp2_vtbl[] = {
    (void *)msp2_qi, (void *)msp2_addref, (void *)msp2_release,
    (void *)msp2_start, (void *)msp2_cont, (void *)msp2_abort, (void *)msp2_ok,
    (void *)msp2_ok, (void *)msp2_ok, (void *)msp2_read, (void *)msp2_seek, (void *)msp2_ok, (void *)msp2_ok
};

typedef struct { void **vtbl; LONG refs; MockSniffProto *proto; } MockProtoCF;
static HRESULT WINAPI mpcf_qi(void *s, const GUID *iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &kIID_IUnknown) || IsEqualGUID(iid, &kIID_IClassFactory)) {
        InterlockedIncrement(&((MockProtoCF *)s)->refs);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static HRESULT WINAPI mpcf_ci(void *s, IUnknown *outer, const GUID *iid, void **out)
{
    if (outer) return CLASS_E_NOAGGREGATION;
    return msp2_qi(((MockProtoCF *)s)->proto, iid, out);
}
static HRESULT WINAPI mpcf_lock(void *s, BOOL f) { (void)s; (void)f; return S_OK; }
static void *g_mpcf_vtbl[] = { (void *)mpcf_qi, (void *)msp2_addref, (void *)msp2_release, (void *)mpcf_ci, (void *)mpcf_lock };

/* Minimal outer sink & bindinfo for BindProtocolObj::Start */
typedef struct { void **vtbl; LONG refs; int throw_rd; int res_count; } OuterSink;
static HRESULT WINAPI os_qi(void *s, const GUID *iid, void **out) { (void)iid; InterlockedIncrement(&((OuterSink *)s)->refs); *out = s; return S_OK; }
static HRESULT WINAPI os_switch(void *s, void *p) { (void)s; (void)p; return S_OK; }
static HRESULT WINAPI os_prog(void *s, ULONG c, LPCWSTR t) { (void)s; (void)c; (void)t; return S_OK; }
static HRESULT WINAPI os_data(void *s, DWORD f, ULONG p, ULONG m)
{
    (void)f; (void)p; (void)m;
    OuterSink *os = (OuterSink *)s;
    if (os->throw_rd) RaiseException(TEST_EXC, 0, 0, NULL);
    return S_OK;
}
static HRESULT WINAPI os_res(void *s, HRESULT hr, DWORD e, LPCWSTR t)
{ (void)hr; (void)e; (void)t; ((OuterSink *)s)->res_count++; return S_OK; }
static void *g_os_vtbl[] = { (void *)os_qi, (void *)msp2_addref, (void *)msp2_release, (void *)os_switch, (void *)os_prog, (void *)os_data, (void *)os_res };

typedef struct { void **vtbl; LONG refs; int throw_addref; } DummyBI;
static ULONG WINAPI dbi_addref(void *s)
{
    DummyBI *b = (DummyBI *)s;
    if (b->throw_addref) RaiseException(TEST_EXC, 0, 0, NULL);
    return (ULONG)InterlockedIncrement(&b->refs);
}
static HRESULT WINAPI dbi_gbi(void *s, DWORD *f, BINDINFO *bi) { (void)s; if (f) *f = 0; (void)bi; return S_OK; }
static HRESULT WINAPI dbi_gbs(void *s, ULONG t, LPOLESTR *a, ULONG c, ULONG *o) { (void)s; (void)t; (void)a; (void)c; if (o) *o = 0; return S_OK; }
static void *g_dbi_vtbl[] = { (void *)os_qi, (void *)dbi_addref, (void *)msp2_release, (void *)dbi_gbi, (void *)dbi_gbs };

/* Review #2: IUriContainer::Release throws SEH after GetIUri returns counted IUri */
static const GUID kIID_IUriContainer = { 0xa158a630, 0xed6f, 0x45fb, { 0xb9,0x87,0xf6,0x86,0x76,0xf5,0x77,0x52 } };
typedef struct { void **vtbl; LONG refs; } CountedUri;
static HRESULT WINAPI curi_stub(void *s) { (void)s; return E_NOTIMPL; }
static void *g_curi_vtbl[28] = {
    (void *)cunk_qi, (void *)cunk_addref, (void *)cunk_release,
    (void *)curi_stub, (void *)curi_stub, (void *)curi_stub, (void *)curi_stub, (void *)curi_stub,
    (void *)curi_stub, (void *)curi_stub, (void *)curi_stub, (void *)curi_stub, (void *)curi_stub,
    (void *)curi_stub, (void *)curi_stub, (void *)curi_stub, (void *)curi_stub, (void *)curi_stub,
    (void *)curi_stub, (void *)curi_stub, (void *)curi_stub, (void *)curi_stub, (void *)curi_stub,
    (void *)curi_stub, (void *)curi_stub, (void *)curi_stub, (void *)curi_stub, (void *)curi_stub
};
typedef struct { void **vtbl; LONG refs; CountedUri *u; } ThrowReleaseUC;
static ULONG WINAPI truc_release(void *s)
{
    ULONG r = (ULONG)InterlockedDecrement(&((ThrowReleaseUC *)s)->refs);
    RaiseException(TEST_EXC, 0, 0, NULL);
    return r;
}
static HRESULT WINAPI truc_geturi(void *s, IUri **out)
{
    CountedUri *u = ((ThrowReleaseUC *)s)->u;
    InterlockedIncrement(&u->refs);
    *out = (IUri *)u;
    return S_OK;
}
static void *g_truc_vtbl[] = { (void *)cunk_qi, (void *)cunk_addref, (void *)truc_release, (void *)truc_geturi };

typedef struct { void **vtbl; LONG refs; ThrowReleaseUC *uc; } MockCtxMk;
static HRESULT WINAPI mcmk_qi(void *s, const GUID *iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &kIID_IUriContainer)) {
        ThrowReleaseUC *uc = ((MockCtxMk *)s)->uc;
        InterlockedIncrement(&uc->refs);
        *out = uc;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static void *g_mcmk_vtbl[23] = {
    (void *)mcmk_qi, (void *)cunk_addref, (void *)cunk_release,
    (void *)curi_stub, (void *)curi_stub, (void *)curi_stub, (void *)curi_stub, (void *)curi_stub,
    (void *)curi_stub, (void *)curi_stub, (void *)curi_stub, (void *)curi_stub, (void *)curi_stub,
    (void *)curi_stub, (void *)curi_stub, (void *)curi_stub, (void *)curi_stub, (void *)curi_stub,
    (void *)curi_stub, (void *)curi_stub, (void *)curi_stub, (void *)curi_stub, (void *)curi_stub
};
typedef HRESULT (WINAPI *pCreateURLMonikerEx2_r)(IMoniker *, IUri *, IMoniker **, DWORD);
typedef struct { pCreateURLMonikerEx2_r fn; IMoniker *ctx; IUri *uri; } MkEx2Arg;
static void call_mkex2_cb(void *arg)
{
    MkEx2Arg *a = (MkEx2Arg *)arg;
    IMoniker *out = NULL;
    a->fn(a->ctx, a->uri, &out, 0);
    if (out) IMoniker_Release(out);
}

/* Review #2: find_protocol_info cf->Release() throws SEH after QI returns IInternetProtocolInfo */
static const GUID kIID_IInternetProtocolInfo = { 0x79eac9ec, 0xbaf9, 0x11ce, { 0x8c,0x82,0x00,0xaa,0x00,0x4b,0xa9,0x0b } };
typedef struct { void **vtbl; LONG refs; } CountedPInfo;
static void *g_cpinfo_vtbl[7] = {
    (void *)cunk_qi, (void *)cunk_addref, (void *)cunk_release,
    (void *)curi_stub, (void *)curi_stub, (void *)curi_stub, (void *)curi_stub
};
typedef struct { void **vtbl; LONG refs; CountedPInfo *pi; int throw_rel; } ThrowRelCF;
static HRESULT WINAPI trcf_qi(void *s, const GUID *iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &kIID_IInternetProtocolInfo)) {
        CountedPInfo *pi = ((ThrowRelCF *)s)->pi;
        InterlockedIncrement(&pi->refs);
        *out = pi;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI trcf_rel(void *s)
{
    ThrowRelCF *c = (ThrowRelCF *)s;
    ULONG r = (ULONG)InterlockedDecrement(&c->refs);
    if (c->throw_rel) RaiseException(TEST_EXC, 0, 0, NULL);
    return r;
}
static void *g_trcf_vtbl[] = { (void *)trcf_qi, (void *)cunk_addref, (void *)trcf_rel, (void *)curi_stub, (void *)curi_stub };
typedef HRESULT (WINAPI *pCoInternetParseUrl_r)(LPCWSTR, PARSEACTION, DWORD, LPWSTR, DWORD, DWORD *, DWORD);
static pCoInternetParseUrl_r g_fn_parseurl = NULL;
static void call_parseurl_cb(void *arg)
{
    (void)arg;
    WCHAR buf[64];
    DWORD got = 0;
    g_fn_parseurl(L"h15pinfo://x", PARSE_CANONICALIZE, 0, buf, 64, &got, 0);
}

typedef struct { IInternetProtocol *bp; OuterSink *sink; DummyBI *bi; } StartBpArg;
static void call_bp_start_cb(void *arg)
{
    StartBpArg *a = (StartBpArg *)arg;
    IInternetProtocol_Start(a->bp, L"h15sniff://x", (IInternetProtocolSink *)a->sink, (IInternetBindInfo *)a->bi, 0x00000008 /* PI_APARTMENTTHREADED */, 0);
}

static void test_h15i_11_and_19_urlmon(void)
{
    HMODULE um = LoadLibraryA("urlmon.dll");
    g_fn_hlink = (pHlinkSimpleNavigateToMoniker)GetProcAddress(um, "HlinkSimpleNavigateToMoniker");
    g_fn_fmtc  = (pFindMediaTypeClass)GetProcAddress(um, "FindMediaTypeClass");

    /* H15I-11 SEH leak: HlinkSimpleNavigateToMoniker */
    if (g_fn_hlink) {
        MockHlinkFrame hf = { g_mhf_vtbl, 1 };
        struct seh_node sn = { 0 };
        int caught = seh_call(call_hlink_cb, &hf, &sn);
        CHECK(caught == 1 && hf.refs == 1, "H15I-11: HlinkSimpleNavigateToMoniker SEH no ref leak (caught=%d refs=%ld)", caught, (long)hf.refs);
    }
    /* H15I-11 SEH leak: FindMediaTypeClass */
    if (g_fn_fmtc) {
        MockBag bag = { g_mbag_vtbl, 1 };
        MockBc bc = { g_mbc_vtbl, 1, &bag };
        struct seh_node sn = { 0 };
        int caught = seh_call(call_fmtc_cb, &bc, &sn);
        CHECK(caught == 1 && bag.refs == 1, "H15I-11: FindMediaTypeClass SEH no ref leak (caught=%d bag.refs=%ld)", caught, (long)bag.refs);
    }

    /* H15I-19: BindProtocolObj in_sniff read_inner_with_buf + ReportData SEH UnwindUndo */
    typedef HRESULT (WINAPI *pCoInternetGetSession)(DWORD, IInternetSession **, DWORD);
    pCoInternetGetSession pGetSess = (pCoInternetGetSession)GetProcAddress(um, "CoInternetGetSession");
    IInternetSession *sess = NULL;
    if (pGetSess && SUCCEEDED(pGetSess(0, &sess, 0)) && sess) {
        MockSniffProto proto = { g_msp2_vtbl, 1, NULL, 0, { 0 }, 0, E_FAIL };
        MockProtoCF cf = { g_mpcf_vtbl, 1, &proto };
        static const GUID kCLSID_H15Sniff = { 0x15151515, 0x1440, 0x4000, { 0x80,0x00,0x00,0x00,0x00,0x00,0x15,0x19 } };
        HRESULT hr = IInternetSession_RegisterNameSpace(sess, (IClassFactory *)&cf, &kCLSID_H15Sniff, L"h15sniff", 0, NULL, 0);
        CHECK(SUCCEEDED(hr), "H15I-19: RegisterNameSpace hr=0x%08lx", (unsigned long)hr);
        if (SUCCEEDED(hr)) {
            IInternetProtocol *bp = NULL;
            hr = IInternetSession_CreateBinding(sess, NULL, L"h15sniff://x", NULL, NULL, &bp, 0);
            CHECK(SUCCEEDED(hr) && bp, "H15I-19: CreateBinding hr=0x%08lx", (unsigned long)hr);
            if (SUCCEEDED(hr) && bp) {
                proto.bp = bp;
                OuterSink sink = { g_os_vtbl, 1, 0, 0 };
                DummyBI bi = { g_dbi_vtbl, 1, 0 };
                IInternetProtocol_Start(bp, L"h15sniff://x", (IInternetProtocolSink *)&sink, (IInternetBindInfo *)&bi, 0x00000010 /* PI_MIMEVERIFICATION */, 0);
                CHECK(proto.reent_got == 4 && memcmp(proto.reent_out, "ABCD", 4) == 0,
                      "H15I-19: read_inner_with_buf in_sniff copies bytes into pv (got=%lu bytes=%02x%02x%02x%02x)",
                      (unsigned long)proto.reent_got, proto.reent_out[0], proto.reent_out[1], proto.reent_out[2], proto.reent_out[3]);
                IInternetProtocol_Terminate(bp, 0);
                IInternetProtocol_Release(bp);
            }

            /* SEH unwind in outer ReportData must decrement in_outer_report_data_ */
            bp = NULL;
            hr = IInternetSession_CreateBinding(sess, NULL, L"h15sniff://x", NULL, NULL, &bp, 0);
            if (SUCCEEDED(hr) && bp) {
                proto.bp = NULL;
                proto.read_calls = 10;
                OuterSink sink = { g_os_vtbl, 1, 1, 0 };
                DummyBI bi = { g_dbi_vtbl, 1, 0 };
                StartBpArg a = { bp, &sink, &bi };
                struct seh_node sn = { 0 };
                int caught = seh_call(call_bp_start_cb, &a, &sn);
                CHECK(caught == 1, "H15I-19: ReportData SEH caught=%d", caught);
                /* Now disarm throw and start again: ReportResult must not be permanently stuck */
                sink.throw_rd = 0;
                sink.res_count = 0;
                proto.read_calls = 10;
                IInternetProtocol_Start(bp, L"h15sniff://x", (IInternetProtocolSink *)&sink, (IInternetBindInfo *)&bi, 0x00000008, 0);
                CHECK(sink.res_count >= 1, "H15I-19: ReportResult delivered after prior ReportData SEH unwind (res_count=%d)", sink.res_count);
                IInternetProtocol_Terminate(bp, 0);
                IInternetProtocol_Release(bp);
            }

            /* Review #1: BindProtocolObj::start_internal SEH in pOIBindInfo->AddRef must not leak proto or sink */
            bp = NULL;
            hr = IInternetSession_CreateBinding(sess, NULL, L"h15sniff://x", NULL, NULL, &bp, 0);
            if (SUCCEEDED(hr) && bp) {
                proto.bp = NULL;
                proto.refs = 1;
                OuterSink sink = { g_os_vtbl, 1, 0, 0 };
                DummyBI bi = { g_dbi_vtbl, 1, 1 /* throw_addref */ };
                StartBpArg a = { bp, &sink, &bi };
                struct seh_node sn = { 0 };
                int caught = seh_call(call_bp_start_cb, &a, &sn);
                CHECK(caught == 1 && proto.refs == 1 && sink.refs == 1,
                      "H15I-11 rev#1: start_internal AddRef SEH no ref leak (caught=%d proto=%ld sink=%ld)",
                      caught, (long)proto.refs, (long)sink.refs);
                IInternetProtocol_Release(bp);
            }
            IInternetSession_UnregisterNameSpace(sess, (IClassFactory *)&cf, L"h15sniff");
        }

        /* Review #2: find_protocol_info cf->Release() throws SEH -> pinfo must not leak */
        g_fn_parseurl = (pCoInternetParseUrl_r)GetProcAddress(um, "CoInternetParseUrl");
        if (g_fn_parseurl) {
            CountedPInfo pi = { g_cpinfo_vtbl, 1 };
            ThrowRelCF trcf = { g_trcf_vtbl, 1, &pi, 0 };
            static const GUID kCLSID_H15PInfo = { 0x15151516, 0x1440, 0x4000, { 0x80,0x00,0x00,0x00,0x00,0x00,0x15,0x11 } };
            if (SUCCEEDED(IInternetSession_RegisterNameSpace(sess, (IClassFactory *)&trcf, &kCLSID_H15PInfo, L"h15pinfo", 0, NULL, 0))) {
                trcf.throw_rel = 1;
                struct seh_node sn = { 0 };
                int caught = seh_call(call_parseurl_cb, NULL, &sn);
                trcf.throw_rel = 0;
                CHECK(caught == 1 && pi.refs == 1,
                      "H15I-11 rev#2: find_protocol_info cf->Release SEH releases pinfo (caught=%d pi=%ld)",
                      caught, (long)pi.refs);
                IInternetSession_UnregisterNameSpace(sess, (IClassFactory *)&trcf, L"h15pinfo");
            }
        }
        IInternetSession_Release(sess);
    }

    /* Review #2: uri_from_moniker uc->Release() throws SEH -> returned IUri must not leak */
    {
        pCreateURLMonikerEx2_r pMkEx2 = (pCreateURLMonikerEx2_r)GetProcAddress(um, "CreateURLMonikerEx2");
        typedef HRESULT (WINAPI *pCreateUri_r)(LPCWSTR, DWORD, DWORD_PTR, IUri **);
        pCreateUri_r pMkUri = (pCreateUri_r)GetProcAddress(um, "CreateUri");
        IUri *rel = NULL;
        if (pMkEx2 && pMkUri && SUCCEEDED(pMkUri(L"http://example.com/r", Uri_CREATE_CANONICALIZE, 0, &rel)) && rel) {
            CountedUri cu = { g_curi_vtbl, 1 };
            ThrowReleaseUC uc = { g_truc_vtbl, 1, &cu };
            MockCtxMk ctx = { g_mcmk_vtbl, 1, &uc };
            MkEx2Arg a = { pMkEx2, (IMoniker *)&ctx, rel };
            struct seh_node sn = { 0 };
            int caught = seh_call(call_mkex2_cb, &a, &sn);
            CHECK(caught == 1 && cu.refs == 1,
                  "H15I-11 rev#2: uri_from_moniker uc->Release SEH releases IUri (caught=%d cu=%ld)",
                  caught, (long)cu.refs);
            IUri_Release(rel);
        }
    }
}

/* ============================================================================
 * 8. H15I-8: GetShellSecurityDescriptor TOCTOU race
 * ============================================================================ */
typedef struct { BYTE auth[6]; DWORD group_id, user_id; } TT_SHELL_USER_SID;
typedef struct {
    TT_SHELL_USER_SID sid;
    DWORD access_type;
    BOOL inherit;
    DWORD access_mask, inherit_mask, inherit_access_mask;
} TT_SHELL_USER_PERMISSION;

typedef void *(WINAPI *pGetShellSecurityDescriptor)(const TT_SHELL_USER_PERMISSION *const *, int);
static volatile int g_sd_stop = 0;
static TT_SHELL_USER_PERMISSION g_sd_perm;
static const TT_SHELL_USER_PERMISSION *volatile g_sd_arr[1];

static DWORD WINAPI sd_racer(void *arg)
{
    (void)arg;
    unsigned i = 0;
    while (!g_sd_stop) {
        g_sd_perm.inherit = (i & 1);
        g_sd_arr[0] = (i & 2) ? &g_sd_perm : (const TT_SHELL_USER_PERMISSION *)g_noaccess;
        i++;
    }
    return 0;
}

static void test_h15i_8_shell_sd_toctou(void)
{
    HMODULE shlw = LoadLibraryA("shlwapi.dll");
    pGetShellSecurityDescriptor fn = (pGetShellSecurityDescriptor)GetProcAddress(shlw, (LPCSTR)(ULONG_PTR)475);
    CHECK(fn != NULL, "H15I-8: GetShellSecurityDescriptor (#475) present");
    if (!fn) return;

    memset(&g_sd_perm, 0, sizeof(g_sd_perm));
    g_sd_perm.sid.auth[5] = 1; /* SECURITY_WORLD_SID_AUTHORITY */
    g_sd_perm.sid.group_id = 0; /* World */
    g_sd_perm.access_type = 0;
    g_sd_perm.access_mask = GENERIC_READ;
    g_sd_perm.inherit_mask = 3;
    g_sd_perm.inherit_access_mask = GENERIC_READ;
    g_sd_arr[0] = &g_sd_perm;

    /* Sanity check single-threaded */
    void *sd0 = fn((const TT_SHELL_USER_PERMISSION *const *)g_sd_arr, 1);
    CHECK(sd0 != NULL && IsValidSecurityDescriptor(sd0), "H15I-8: valid SD created");
    if (sd0) LocalFree(sd0);

    g_sd_stop = 0;
    HANDLE th = CreateThread(NULL, 0, sd_racer, NULL, 0, NULL);
    int valid_cnt = 0;
    for (int i = 0; i < 400; i++) {
        void *sd = fn((const TT_SHELL_USER_PERMISSION *const *)g_sd_arr, 1);
        if (sd) {
            if (IsValidSecurityDescriptor(sd)) valid_cnt++;
            LocalFree(sd);
        }
    }
    g_sd_stop = 1;
    if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
    CHECK(1, "H15I-8: GetShellSecurityDescriptor survived 400 TOCTOU iterations (valid=%d)", valid_cnt);
}

/* ============================================================================
 * 9. H15I-4: Stream::CopyTo, StreamOverRas::CopyTo, tt_stream_inside spoofed vtable
 * ============================================================================ */
typedef struct { void **vtbl; LONG refs; } MockRas;
static HRESULT WINAPI mras_qi(void *s, const GUID *iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &kIID_IUnknown) || IsEqualGUID(iid, &kIID_IRandomAccessStream)) {
        InterlockedIncrement(&((MockRas *)s)->refs);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static HRESULT WINAPI mras_stub(void *s) { (void)s; return E_NOTIMPL; }
static void *g_mras_vtbl[16] = {
    (void *)mras_qi, (void *)msp2_addref, (void *)msp2_release,
    (void *)mras_stub, (void *)mras_stub, (void *)mras_stub,
    (void *)mras_stub, (void *)mras_stub, (void *)mras_stub,
    (void *)mras_stub, (void *)mras_stub, (void *)mras_stub,
    (void *)mras_stub, (void *)mras_stub, (void *)mras_stub,
    (void *)mras_stub
};

typedef HRESULT (WINAPI *pCreateStreamOverRandomAccessStream)(IUnknown *, REFIID, void **);
typedef IStream *(WINAPI *pSHCreateMemStream)(const BYTE *, UINT);

static void test_h15i_4_spoofed_vtable(void)
{
    HMODULE shlw = LoadLibraryA("shlwapi.dll");
    HMODULE shc  = LoadLibraryA("shcore.dll");
    pSHCreateMemStream mk_mem = (pSHCreateMemStream)GetProcAddress(shlw, "SHCreateMemStream");
    pCreateStreamOverRandomAccessStream mk_sor = (pCreateStreamOverRandomAccessStream)GetProcAddress(shc, "CreateStreamOverRandomAccessStream");
    CHECK(mk_mem != NULL && mk_sor != NULL, "H15I-4: stream exports present");
    if (!mk_mem || !mk_sor) return;

    BYTE init[4] = { 1, 2, 3, 4 };
    IStream *ms = mk_mem(init, 4);
    CHECK(ms != NULL, "H15I-4: SHCreateMemStream");
    if (!ms) return;

    /* Place fake struct at very end of RW page right before PAGE_NOACCESS so only vptr is readable */
    void **fake_at_end = (void **)(g_guard_pair + 4096 - sizeof(void *));
    *fake_at_end = *(void **)ms;
    ULARGE_INTEGER zero_cb = { { 0, 0 } }, rd = { { 0, 0 } }, wr = { { 0, 0 } };
    HRESULT hr = IStream_CopyTo(ms, (IStream *)fake_at_end, zero_cb, &rd, &wr);
    CHECK(hr == S_OK, "H15I-4: Stream::CopyTo ignores spoofed-vtable guest object (hr=0x%08lx)", (unsigned long)hr);

    MockRas ras = { g_mras_vtbl, 1 };
    IStream *sor = NULL;
    hr = mk_sor((IUnknown *)&ras, &kIID_IStream, (void **)&sor);
    CHECK(SUCCEEDED(hr) && sor != NULL, "H15I-4: CreateStreamOverRandomAccessStream hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && sor) {
        *fake_at_end = *(void **)sor;
        /* StreamOverRas::CopyTo with spoofed StreamOverRas vtable */
        hr = IStream_CopyTo(sor, (IStream *)fake_at_end, zero_cb, &rd, &wr);
        CHECK(hr == S_OK, "H15I-4: StreamOverRas::CopyTo ignores spoofed vtable (hr=0x%08lx)", (unsigned long)hr);

        /* Stream::CopyTo -> tt_stream_inside with spoofed StreamOverRas vtable */
        hr = IStream_CopyTo(ms, (IStream *)fake_at_end, zero_cb, &rd, &wr);
        CHECK(hr == S_OK, "H15I-4: tt_stream_inside ignores spoofed StreamOverRas vtable (hr=0x%08lx)", (unsigned long)hr);

        IStream_Release(sor);
    }
    IStream_Release(ms);
}

/* ============================================================================
 * 10. H15I-10 & H15I-11 (probe parts): unprobed guest COM vtables
 * ============================================================================ */
typedef HRESULT (WINAPI *pIStream_Copy)(IStream *, IStream *, DWORD);
typedef HRESULT (WINAPI *pIStream_WriteStr)(IStream *, LPCWSTR);
typedef HRESULT (WINAPI *pIStream_ReadStr)(IStream *, LPWSTR *);
typedef HRESULT (WINAPI *pSHTaskPoolQueueTask)(DWORD, DWORD, DWORD, DWORD, void *, void **);
typedef HRESULT (WINAPI *pCoInternetParseIUri)(IUri *, PARSEACTION, DWORD, LPWSTR, DWORD, DWORD *, DWORD_PTR);
typedef HRESULT (WINAPI *pCoInternetCombineIUri)(IUri *, IUri *, DWORD, IUri **, DWORD_PTR);
typedef HRESULT (WINAPI *pCoInternetGetSecurityUrlEx)(IUri *, IUri **, PSUACTION, DWORD_PTR);
typedef HRESULT (WINAPI *pCreateURLMonikerEx2)(IMoniker *, IUri *, IMoniker **, DWORD);
typedef HRESULT (WINAPI *pBindAsyncMoniker)(IMoniker *, DWORD, IBindStatusCallback *, REFIID, void **);

static void test_h15i_10_and_11_probes(void)
{
    /* Fake COM object with vtable pointer pointing to PAGE_NOACCESS */
    void *bad_obj_vtbl_ptr = g_noaccess;
    /* Fake COM object with readable vtable whose slots point to non-executable stack data */
    static BYTE nx_data[16] = { 0xC3 };
    void *nx_slots[8] = { nx_data, nx_data, nx_data, nx_data, nx_data, nx_data, nx_data, nx_data };
    void *nx_obj = nx_slots;

    HMODULE shc = LoadLibraryA("shcore.dll");
    pIStream_Copy pCopy     = (pIStream_Copy)GetProcAddress(shc, "IStream_Copy");
    pIStream_WriteStr pWStr = (pIStream_WriteStr)GetProcAddress(shc, "IStream_WriteStr");
    pIStream_ReadStr pRStr  = (pIStream_ReadStr)GetProcAddress(shc, "IStream_ReadStr");
    pSHTaskPoolQueueTask pQ = (pSHTaskPoolQueueTask)GetProcAddress(shc, "SHTaskPoolQueueTask");

    if (pCopy) {
        HRESULT hr = pCopy((IStream *)&bad_obj_vtbl_ptr, (IStream *)&bad_obj_vtbl_ptr, 4);
        CHECK(hr == E_INVALIDARG, "H15I-10: IStream_Copy(noaccess vtbl) -> E_INVALIDARG (0x%08lx)", (unsigned long)hr);
    }
    if (pWStr) {
        HRESULT hr = pWStr((IStream *)&bad_obj_vtbl_ptr, L"hi");
        CHECK(hr == E_INVALIDARG, "H15I-10: IStream_WriteStr(noaccess vtbl) -> E_INVALIDARG (0x%08lx)", (unsigned long)hr);
    }
    if (pRStr) {
        LPWSTR out = NULL;
        HRESULT hr = pRStr((IStream *)&bad_obj_vtbl_ptr, &out);
        CHECK(hr == E_INVALIDARG && out == NULL, "H15I-10: IStream_ReadStr(noaccess vtbl) -> E_INVALIDARG (0x%08lx)", (unsigned long)hr);
    }
    if (pQ) {
        HRESULT hr = pQ(0, 0, 0, 0, &nx_obj, NULL);
        CHECK(hr == E_INVALIDARG, "H15I-10: SHTaskPoolQueueTask(NX vtbl slots) -> E_INVALIDARG (0x%08lx)", (unsigned long)hr);
    }

    HMODULE um = LoadLibraryA("urlmon.dll");
    pCoInternetParseIUri pParseIUri = (pCoInternetParseIUri)GetProcAddress(um, "CoInternetParseIUri");
    pCoInternetCombineIUri pCombIUri = (pCoInternetCombineIUri)GetProcAddress(um, "CoInternetCombineIUri");
    pCoInternetGetSecurityUrlEx pSecEx = (pCoInternetGetSecurityUrlEx)GetProcAddress(um, "CoInternetGetSecurityUrlEx");
    pCreateURLMonikerEx2 pMkEx2 = (pCreateURLMonikerEx2)GetProcAddress(um, "CreateURLMonikerEx2");
    pBindAsyncMoniker pBindAsync = (pBindAsyncMoniker)GetProcAddress(um, "BindAsyncMoniker");

    typedef HRESULT (WINAPI *pCreateUri)(LPCWSTR, DWORD, DWORD_PTR, IUri **);
    pCreateUri pMkUri = (pCreateUri)GetProcAddress(um, "CreateUri");
    IUri *real_uri = NULL;
    if (pMkUri) pMkUri(L"http://example.com/a", Uri_CREATE_CANONICALIZE, 0, &real_uri);

    if (pParseIUri) {
        WCHAR buf[64];
        DWORD got = 0;
        HRESULT hr = pParseIUri((IUri *)&bad_obj_vtbl_ptr, PARSE_CANONICALIZE, 0, buf, 64, &got, 0);
        CHECK(hr == E_INVALIDARG, "H15I-11: CoInternetParseIUri(noaccess vtbl) -> E_INVALIDARG (0x%08lx)", (unsigned long)hr);
    }
    if (pCombIUri && real_uri) {
        IUri *out = NULL;
        HRESULT hr = pCombIUri((IUri *)&bad_obj_vtbl_ptr, real_uri, 0, &out, 0);
        CHECK(hr == E_INVALIDARG && out == NULL, "H15I-11: CoInternetCombineIUri(noaccess vtbl) -> E_INVALIDARG (0x%08lx)", (unsigned long)hr);
    }
    if (pSecEx) {
        IUri *out = NULL;
        HRESULT hr = pSecEx((IUri *)&bad_obj_vtbl_ptr, &out, PSU_DEFAULT, 0);
        CHECK(hr == E_INVALIDARG && out == NULL, "H15I-11: CoInternetGetSecurityUrlEx(noaccess vtbl) -> E_INVALIDARG (0x%08lx)", (unsigned long)hr);
    }
    if (pMkEx2) {
        IMoniker *mk = NULL;
        HRESULT hr = pMkEx2(NULL, (IUri *)&bad_obj_vtbl_ptr, &mk, 0);
        CHECK(hr == E_INVALIDARG && mk == NULL, "H15I-11: CreateURLMonikerEx2(noaccess vtbl) -> E_INVALIDARG (0x%08lx)", (unsigned long)hr);
    }
    if (pBindAsync) {
        void *out = NULL;
        HRESULT hr = pBindAsync((IMoniker *)&bad_obj_vtbl_ptr, 0, NULL, &kIID_IUnknown, &out);
        CHECK(hr == E_INVALIDARG && out == NULL, "H15I-11: BindAsyncMoniker(noaccess vtbl) -> E_INVALIDARG (0x%08lx)", (unsigned long)hr);
    }
    if (real_uri) IUri_Release(real_uri);
}

/* ============================================================================
 * 11. H15I-2/21 sanity check via SHGetImageList + IImageList::Copy
 * ============================================================================ */
typedef HRESULT (WINAPI *pSHGetImageList)(int, REFIID, void **);
static void test_h15i_2_and_21_imagelist(void)
{
    HMODULE sh32 = LoadLibraryA("shell32.dll");
    pSHGetImageList fn = (pSHGetImageList)GetProcAddress(sh32, "SHGetImageList");
    CHECK(fn != NULL, "H15I-2/21: SHGetImageList export present");
    if (!fn) return;
    IImageList *iml = NULL;
    HRESULT hr = fn(1 /* SHIL_SMALL */, &kIID_IImageList, (void **)&iml);
    CHECK(SUCCEEDED(hr) && iml != NULL, "H15I-2/21: SHGetImageList hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && iml) {
        IImageList *cloned = NULL;
        hr = IImageList_Clone(iml, &kIID_IImageList, (void **)&cloned);
        if (SUCCEEDED(hr) && cloned) {
            /* Invalid punkSrc must return E_INVALIDARG */
            hr = IImageList_Copy(cloned, 0, (IUnknown *)g_noaccess, 0, 0);
            CHECK(hr == E_INVALIDARG, "H15I-21: IImageList::Copy(bad punkSrc) -> E_INVALIDARG (0x%08lx)", (unsigned long)hr);
            IImageList_Release(cloned);
        }
        IImageList_Release(iml);
    }
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    g_noaccess = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    g_guard_pair = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    DWORD oldp = 0;
    VirtualProtect(g_guard_pair + 4096, 4096, PAGE_NOACCESS, &oldp);

    /* Non-crashing behavioral checks first */
    test_h15i_22_path_unexpand();
    test_h15i_23_contextmenu_unicode();
    test_h15i_1_and_17_ieframe();
    test_h15i_18_seh_leaks();
    test_h15i_3_acc_enum();
    test_h15i_11_and_19_urlmon();
    test_h15i_2_and_21_imagelist();
    /* Crash/probe/TOCTOU checks */
    test_h15i_14_filestream();
    test_h15i_8_shell_sd_toctou();
    test_h15i_4_spoofed_vtable();
    test_h15i_10_and_11_probes();

    VirtualFree(g_guard_pair, 0, MEM_RELEASE);
    VirtualFree(g_noaccess, 0, MEM_RELEASE);
    CoUninitialize();

    if (g_fail == 0) {
        printf("TEST_H15I_SHL_1440 OK (%d checks)\n", g_pass);
        return 0;
    }
    fprintf(stderr, "TEST_H15I_SHL_1440 FAILED (%d passed, %d failed)\n", g_pass, g_fail);
    return 1;
}
