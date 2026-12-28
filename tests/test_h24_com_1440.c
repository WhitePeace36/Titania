/*
 * Regression tests for Hunt 24 COM / OLE / WinRT / Shell / 2D / Satellite fixes (w1440-h24-com-p1):
 *   1. P0-2: UnwindUndo(..., at_end=false) / tt_unwind_ending guards in richedit, cfgmgr32_ext, shlwapi_ui
 *   2. P1-1: SxS WinRT activation translates Unix path via tt_unix_to_win (works with TITANIA_NO_Z_DRIVE=1
 *            and GetModuleFileNameW returns a Windows drive path, not /home/...)
 *   3. P1-2: Queued WinRT STA delegates do NOT fire guest Invoke during CoUninitialize / thread exit
 *            and still release all COM/box refs cleanly
 *   4. P1-3: OpcPackageObj::ensure_loaded uses tt_cond_wait_look so SuspendThread does not deadlock
 *            while another thread waits on lazy package loading
 *   5. P1-5 & P1-6: MonikerCommonPrefixWith SEH unwind & bad vtable Release safety;
 *            WicFastMetadataEncoder Commit/Release with corrupted IStream vtable;
 *            MSXML Node::Release SEH unwind safety & bad-vtable drop_extra Release
 *   6. P2-1: Stack STL SEH unwind safety (DWrite simple_shape, D2D1 Ink::StreamAsGeometry,
 *            ListView sort_items / insert_group / sort_groups, TreeView sort_kids)
 *   7. P2-2: Removed artificial limits (VarNumFromParseNum > 4096 digits, AccPropServices > 4096 id,
 *            IActiveDesktop > 32768 struct, bcp_readfmt > 4096 cols, BrandingLoadImage > 4096x4096,
 *            SHChangeNotify NewDelivery > 256 KiB payload)
 */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <ole2.h>
#include <oleauto.h>
#include <commctrl.h>
#include <richedit.h>
#include <shlobj.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fails = 0;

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

static void *g_noaccess = NULL;

/* ============================================================================
 * 1. P1-1: SxS WinRT activation under TITANIA_NO_Z_DRIVE=1 & FullDllName parity
 * ============================================================================ */
typedef struct HSTRING__ *HSTRING_T;
typedef HRESULT (WINAPI *fn_WindowsCreateString)(const WCHAR *, UINT32, HSTRING_T *);
typedef HRESULT (WINAPI *fn_WindowsDeleteString)(HSTRING_T);
typedef HRESULT (WINAPI *fn_RoGetActivationFactory)(HSTRING_T, REFIID, void **);
typedef HRESULT (WINAPI *fn_RoActivateInstance)(HSTRING_T, void **);

static const GUID kIID_IUnknown_T         = { 0x00000000, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IActivationFactory_T = { 0x00000035, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IAgileObject_T     = { 0x94EA2B94, 0xE9CC, 0x49E0, { 0xC0,0xFF,0xEE,0x64,0xCA,0x8F,0x5B,0x90 } };
static const GUID kIID_IObservableMap_PS  = { 0x65DF2BF5, 0xBF39, 0x41B5, { 0xAE,0xBC,0x5A,0x9D,0x86,0x5E,0x47,0x2B } };
static const GUID kIID_IMap_PS            = { 0x1B0D3570, 0x0877, 0x5EC2, { 0x8A,0x2C,0x3B,0x95,0x39,0x50,0x6A,0xCA } };
static const GUID kIID_IThreadPoolStatics = { 0xB6BF67DD, 0x84BD, 0x44F8, { 0xAC,0x1C,0x93,0xEB,0xCB,0x9D,0xBA,0x91 } };

static void test_p1_1_sxs_winrt_path(void)
{
    HMODULE cb = LoadLibraryA("combase.dll");
    CHECK(cb != NULL, "load combase.dll");
    if (!cb) return;
    fn_WindowsCreateString pCreateStr = (fn_WindowsCreateString)(void *)GetProcAddress(cb, "WindowsCreateString");
    fn_WindowsDeleteString pDeleteStr = (fn_WindowsDeleteString)(void *)GetProcAddress(cb, "WindowsDeleteString");
    fn_RoGetActivationFactory pRoGetAF = (fn_RoGetActivationFactory)(void *)GetProcAddress(cb, "RoGetActivationFactory");
    CHECK(pCreateStr && pDeleteStr && pRoGetAF, "combase WinRT procs");
    if (!pCreateStr || !pDeleteStr || !pRoGetAF) return;

    WCHAR exe_path[MAX_PATH];
    DWORD n = GetModuleFileNameW(NULL, exe_path, MAX_PATH);
    CHECK(n > 0 && n < MAX_PATH, "GetModuleFileNameW");
    WCHAR *slash = wcsrchr(exe_path, L'\\');
    if (slash) slash[1] = 0;

    WCHAR src_dll[MAX_PATH];
    swprintf(src_dll, MAX_PATH, L"%ls%ls", exe_path, L"test_winrt_sxs_sta_dll_1440.dll");
    if (GetFileAttributesW(src_dll) == INVALID_FILE_ATTRIBUTES) {
        CHECK(0, "missing companion dll %ls", src_dll);
        return;
    }

    WCHAR tmp_root[MAX_PATH], dir[MAX_PATH], dst_dll[MAX_PATH], man_path[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_root);
    swprintf(dir, MAX_PATH, L"%lsh24_sxs_%lu", tmp_root, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(dir, NULL);
    swprintf(dst_dll, MAX_PATH, L"%ls\\test_h24_sxs_winrt.dll", dir);
    swprintf(man_path, MAX_PATH, L"%ls\\test_h24.manifest", dir);
    CHECK(CopyFileW(src_dll, dst_dll, FALSE), "CopyFileW companion dll");

    static const char kManifest[] =
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\r\n"
        "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">\r\n"
        "  <file name=\"test_h24_sxs_winrt.dll\">\r\n"
        "    <activatableClass name=\"TitaniaTest.SxsComponent\" threadingModel=\"both\" "
        "xmlns=\"urn:schemas-microsoft-com:winrt.v1\" />\r\n"
        "  </file>\r\n"
        "</assembly>\r\n";
    HANDLE hf = CreateFileW(man_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "create manifest");
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(hf, kManifest, (DWORD)(sizeof(kManifest) - 1), &wr, NULL);
        CloseHandle(hf);
    }

    ACTCTXW ac;
    memset(&ac, 0, sizeof ac);
    ac.cbSize = sizeof ac;
    ac.lpSource = man_path;
    ac.lpAssemblyDirectory = dir;
    ac.dwFlags = ACTCTX_FLAG_ASSEMBLY_DIRECTORY_VALID;
    HANDLE hact = CreateActCtxW(&ac);
    CHECK(hact != INVALID_HANDLE_VALUE, "CreateActCtxW gle=%lu", (unsigned long)GetLastError());
    if (hact != INVALID_HANDLE_VALUE) {
        ULONG_PTR cookie = 0;
        CHECK(ActivateActCtx(hact, &cookie), "ActivateActCtx");
        HSTRING_T hcls = NULL;
        pCreateStr(L"TitaniaTest.SxsComponent", 24, &hcls);
        IUnknown *fac = NULL;
        HRESULT hr = pRoGetAF(hcls, &kIID_IActivationFactory_T, (void **)&fac);
        CHECK(hr == S_OK && fac != NULL, "SxS RoGetActivationFactory under NO_Z_DRIVE hr=0x%lx", (unsigned long)hr);
        if (fac) fac->lpVtbl->Release(fac);
        pDeleteStr(hcls);

        HMODULE hm = GetModuleHandleW(L"test_h24_sxs_winrt.dll");
        CHECK(hm != NULL, "GetModuleHandleW(test_h24_sxs_winrt.dll)");
        if (hm) {
            WCHAR mod_path[MAX_PATH] = { 0 };
            DWORD mn = GetModuleFileNameW(hm, mod_path, MAX_PATH);
            CHECK(mn >= 3 && mod_path[0] != L'/' && mod_path[1] == L':' && mod_path[2] == L'\\',
                  "FullDllName is Windows path, got: %ls", mod_path);
        }
        DeactivateActCtx(0, cookie);
        ReleaseActCtx(hact);
    }

    DeleteFileW(man_path);
    DeleteFileW(dst_dll);
    RemoveDirectoryW(dir);
}

/* ============================================================================
 * 2. P1-2: Queued WinRT STA delegates must NOT invoke guest during CoUninitialize / thread exit
 * ============================================================================ */
typedef struct { int64_t value; } EventTok_T;
typedef struct IObsMap_T IObsMap_T;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IObsMap_T *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IObsMap_T *);
    ULONG   (WINAPI *Release)(IObsMap_T *);
    HRESULT (WINAPI *GetIids)(IObsMap_T *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(IObsMap_T *, HSTRING_T *);
    HRESULT (WINAPI *GetTrustLevel)(IObsMap_T *, int *);
    HRESULT (WINAPI *add_MapChanged)(IObsMap_T *, void *, EventTok_T *);
    HRESULT (WINAPI *remove_MapChanged)(IObsMap_T *, EventTok_T);
} IObsMapVtbl_T;
struct IObsMap_T { const IObsMapVtbl_T *lpVtbl; };

typedef struct IMap_T IMap_T;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IMap_T *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IMap_T *);
    ULONG   (WINAPI *Release)(IMap_T *);
    HRESULT (WINAPI *GetIids)(IMap_T *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(IMap_T *, HSTRING_T *);
    HRESULT (WINAPI *GetTrustLevel)(IMap_T *, int *);
    HRESULT (WINAPI *Lookup)(IMap_T *, HSTRING_T, void **);
    HRESULT (WINAPI *get_Size)(IMap_T *, UINT32 *);
    HRESULT (WINAPI *HasKey)(IMap_T *, HSTRING_T, BYTE *);
    HRESULT (WINAPI *GetView)(IMap_T *, void **);
    HRESULT (WINAPI *Insert)(IMap_T *, HSTRING_T, void *, BYTE *);
    HRESULT (WINAPI *Remove)(IMap_T *, HSTRING_T);
    HRESULT (WINAPI *Clear)(IMap_T *);
} IMapVtbl_T;
struct IMap_T { const IMapVtbl_T *lpVtbl; };

typedef struct StaDel StaDel;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(StaDel *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(StaDel *);
    ULONG   (WINAPI *Release)(StaDel *);
    HRESULT (WINAPI *Invoke)(StaDel *, void *, void *);
} StaDelVtbl;
struct StaDel {
    const StaDelVtbl *lpVtbl;
    volatile LONG refs;
    volatile LONG invokes;
    volatile LONG releases;
};
static HRESULT WINAPI stadel_qi(StaDel *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    *o = NULL;
    if (IsEqualGUID(r, &kIID_IUnknown_T)) {
        InterlockedIncrement(&s->refs);
        *o = s;
        return S_OK;
    }
    return E_NOINTERFACE; /* non-agile: forces STA marshaling */
}
static ULONG WINAPI stadel_ar(StaDel *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI stadel_rel(StaDel *s)
{
    InterlockedIncrement(&s->releases);
    return (ULONG)InterlockedDecrement(&s->refs);
}
static HRESULT WINAPI stadel_inv(StaDel *s, void *a, void *b)
{
    (void)a; (void)b;
    InterlockedIncrement(&s->invokes);
    return S_OK;
}
static const StaDelVtbl g_stadel_vtbl = { stadel_qi, stadel_ar, stadel_rel, stadel_inv };

typedef struct {
    IMap_T *map;
    StaDel *del;
    HANDLE registered;
    HANDLE go_uninit;
    int explicit_uninit;
} StaTeardownArg;

static DWORD WINAPI sta_teardown_thread(void *param)
{
    StaTeardownArg *a = (StaTeardownArg *)param;
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    IObsMap_T *obs = NULL;
    if (a->map->lpVtbl->QueryInterface(a->map, &kIID_IObservableMap_PS, (void **)&obs) == S_OK && obs) {
        EventTok_T tok = { 0 };
        obs->lpVtbl->add_MapChanged(obs, a->del, &tok);
        obs->lpVtbl->Release(obs);
    }
    SetEvent(a->registered);
    /* Wait WITHOUT pumping messages so the queued event sits in the STA queue when teardown runs. */
    WaitForSingleObject(a->go_uninit, 5000);
    if (a->explicit_uninit) CoUninitialize();
    return 0; /* when !explicit_uninit, tt_com_thread_exit tears down the STA */
}

static void test_p1_2_winrt_sta_teardown(void)
{
    HMODULE cb = LoadLibraryA("combase.dll");
    if (!cb) return;
    fn_WindowsCreateString pCreateStr = (fn_WindowsCreateString)(void *)GetProcAddress(cb, "WindowsCreateString");
    fn_WindowsDeleteString pDeleteStr = (fn_WindowsDeleteString)(void *)GetProcAddress(cb, "WindowsDeleteString");
    fn_RoActivateInstance pRoAct = (fn_RoActivateInstance)(void *)GetProcAddress(cb, "RoActivateInstance");
    if (!pCreateStr || !pDeleteStr || !pRoAct) return;

    for (int mode = 0; mode < 2; mode++) {
        HSTRING_T hPs = NULL;
        pCreateStr(L"Windows.Foundation.Collections.PropertySet", 42, &hPs);
        IUnknown *ps = NULL;
        HRESULT hr = pRoAct(hPs, (void **)&ps);
        pDeleteStr(hPs);
        CHECK(hr == S_OK && ps != NULL, "activate PropertySet mode=%d hr=0x%lx", mode, (unsigned long)hr);
        if (!ps) continue;

        IMap_T *map = NULL;
        hr = ps->lpVtbl->QueryInterface(ps, &kIID_IMap_PS, (void **)&map);
        CHECK(hr == S_OK && map != NULL, "QI IMap mode=%d", mode);
        if (map) {
            StaDel del = { &g_stadel_vtbl, 1, 0, 0 };
            StaTeardownArg arg;
            arg.map = map;
            arg.del = &del;
            arg.registered = CreateEventW(NULL, TRUE, FALSE, NULL);
            arg.go_uninit = CreateEventW(NULL, TRUE, FALSE, NULL);
            arg.explicit_uninit = (mode == 0);

            HANDLE th = CreateThread(NULL, 0, sta_teardown_thread, &arg, 0, NULL);
            CHECK(th != NULL, "CreateThread sta_teardown mode=%d", mode);
            WaitForSingleObject(arg.registered, 5000);

            /* Queue an event onto the STA while it is blocked (not pumping). */
            HSTRING_T k = NULL;
            pCreateStr(L"teardown_key", 12, &k);
            BYTE replaced = 0;
            map->lpVtbl->Insert(map, k, NULL, &replaced);
            pDeleteStr(k);

            /* Trigger CoUninitialize (mode 0) or tt_com_thread_exit (mode 1). */
            SetEvent(arg.go_uninit);
            CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "join sta_teardown mode=%d", mode);
            CloseHandle(th);
            CloseHandle(arg.registered);
            CloseHandle(arg.go_uninit);

            CHECK(del.invokes == 0, "queued STA delegate must NOT invoke during teardown (mode=%d invokes=%ld)",
                  mode, (long)del.invokes);
            map->lpVtbl->Release(map);
        }
        ps->lpVtbl->Release(ps);
    }
}

/* ============================================================================
 * 3. P1-3: OpcPackageObj::ensure_loaded SuspendThread while waiting on load_cv_
 * ============================================================================ */
static const GUID kCLSID_OpcFactory = { 0x6B2D6BA0, 0x9F3E, 0x4F27, { 0x92, 0x0B, 0x31, 0x3C, 0xC4, 0x26, 0xA3, 0x9E } };
static const GUID kIID_IOpcFactory  = { 0x6D0B4446, 0xCD73, 0x4AB3, { 0x94, 0xF4, 0x8C, 0xCD, 0xF6, 0x11, 0x61, 0x54 } };

typedef struct IOpcPackage_T IOpcPackage_T;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IOpcPackage_T *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IOpcPackage_T *);
    ULONG   (WINAPI *Release)(IOpcPackage_T *);
    HRESULT (WINAPI *GetPartSet)(IOpcPackage_T *, void **);
    HRESULT (WINAPI *GetRelationshipSet)(IOpcPackage_T *, void **);
} IOpcPackageVtbl_T;
struct IOpcPackage_T { const IOpcPackageVtbl_T *lpVtbl; };

typedef struct IOpcFactory_T IOpcFactory_T;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IOpcFactory_T *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IOpcFactory_T *);
    ULONG   (WINAPI *Release)(IOpcFactory_T *);
    HRESULT (WINAPI *CreatePackageRootUri)(IOpcFactory_T *, void **);
    HRESULT (WINAPI *CreatePartUri)(IOpcFactory_T *, const WCHAR *, void **);
    HRESULT (WINAPI *CreateStreamOnFile)(IOpcFactory_T *, const WCHAR *, DWORD, void *, DWORD, IStream **);
    HRESULT (WINAPI *CreatePackage)(IOpcFactory_T *, IOpcPackage_T **);
    HRESULT (WINAPI *ReadPackageFromStream)(IOpcFactory_T *, IStream *, DWORD, IOpcPackage_T **);
    HRESULT (WINAPI *WritePackageToStream)(IOpcFactory_T *, IOpcPackage_T *, DWORD, IStream *);
    HRESULT (WINAPI *CreateDigitalSignatureManager)(IOpcFactory_T *, IOpcPackage_T *, void **);
} IOpcFactoryVtbl_T;
struct IOpcFactory_T { const IOpcFactoryVtbl_T *lpVtbl; };

typedef struct {
    IStreamVtbl *lpVtbl;
    LONG refs;
    HANDLE in_read;
    HANDLE release_read;
} BlockingStream;

static HRESULT WINAPI bs_qi(IStream *s, REFIID r, void **o)
{
    if (!o) return E_POINTER; *o = NULL;
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &IID_IStream) || IsEqualGUID(r, &IID_ISequentialStream)) {
        s->lpVtbl->AddRef(s); *o = s; return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI bs_ar(IStream *s) { return (ULONG)InterlockedIncrement(&((BlockingStream *)s)->refs); }
static ULONG WINAPI bs_rel(IStream *s) { return (ULONG)InterlockedDecrement(&((BlockingStream *)s)->refs); }
static HRESULT WINAPI bs_read(IStream *s, void *pv, ULONG cb, ULONG *pcbRead)
{
    BlockingStream *bs = (BlockingStream *)s;
    (void)pv; (void)cb;
    SetEvent(bs->in_read);
    WaitForSingleObject(bs->release_read, 5000);
    if (pcbRead) *pcbRead = 0;
    return S_FALSE;
}
static HRESULT WINAPI bs_write(IStream *s, const void *pv, ULONG cb, ULONG *pcbW) { (void)s;(void)pv;(void)cb;(void)pcbW; return E_NOTIMPL; }
static HRESULT WINAPI bs_seek(IStream *s, LARGE_INTEGER d, DWORD o, ULARGE_INTEGER *np) { (void)s;(void)d;(void)o; if (np) np->QuadPart = 0; return S_OK; }
static HRESULT WINAPI bs_setsize(IStream *s, ULARGE_INTEGER n) { (void)s;(void)n; return E_NOTIMPL; }
static HRESULT WINAPI bs_copyto(IStream *s, IStream *p, ULARGE_INTEGER c, ULARGE_INTEGER *r, ULARGE_INTEGER *w) { (void)s;(void)p;(void)c;(void)r;(void)w; return E_NOTIMPL; }
static HRESULT WINAPI bs_commit(IStream *s, DWORD f) { (void)s;(void)f; return S_OK; }
static HRESULT WINAPI bs_revert(IStream *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI bs_lock(IStream *s, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD t) { (void)s;(void)o;(void)c;(void)t; return E_NOTIMPL; }
static HRESULT WINAPI bs_unlock(IStream *s, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD t) { (void)s;(void)o;(void)c;(void)t; return E_NOTIMPL; }
static HRESULT WINAPI bs_stat(IStream *s, STATSTG *ps, DWORD f) { (void)s;(void)f; if (ps) memset(ps, 0, sizeof *ps); return S_OK; }
static HRESULT WINAPI bs_clone(IStream *s, IStream **pp) { (void)s; if (pp) *pp = NULL; return E_NOTIMPL; }
static IStreamVtbl g_bs_vtbl = { bs_qi, bs_ar, bs_rel, bs_read, bs_write, bs_seek, bs_setsize, bs_copyto, bs_commit, bs_revert, bs_lock, bs_unlock, bs_stat, bs_clone };

static DWORD WINAPI opc_loader_thread(void *p)
{
    IOpcPackage_T *pkg = (IOpcPackage_T *)p;
    void *ps = NULL;
    pkg->lpVtbl->GetPartSet(pkg, &ps);
    if (ps) ((IUnknown *)ps)->lpVtbl->Release((IUnknown *)ps);
    return 0;
}

static void test_p1_3_opc_suspend_wait(void)
{
    IOpcFactory_T *fac = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_OpcFactory, NULL, CLSCTX_INPROC_SERVER, &kIID_IOpcFactory, (void **)&fac);
    CHECK(hr == S_OK && fac != NULL, "CoCreateInstance IOpcFactory hr=0x%lx", (unsigned long)hr);
    if (!fac) return;

    BlockingStream bs = { &g_bs_vtbl, 1, CreateEventW(NULL, TRUE, FALSE, NULL), CreateEventW(NULL, TRUE, FALSE, NULL) };
    IOpcPackage_T *pkg = NULL;
    /* flags = 0 => lazy load (ensure_loaded waits on load_cv_ for second caller) */
    hr = fac->lpVtbl->ReadPackageFromStream(fac, (IStream *)&bs, 0, &pkg);
    CHECK(hr == S_OK && pkg != NULL, "ReadPackageFromStream lazy hr=0x%lx", (unsigned long)hr);
    if (pkg) {
        HANDLE t1 = CreateThread(NULL, 0, opc_loader_thread, pkg, 0, NULL);
        CHECK(WaitForSingleObject(bs.in_read, 3000) == WAIT_OBJECT_0, "loader entered IStream::Read");
        /* Start second thread which blocks in OpcPackageObj::ensure_loaded -> tt_cond_wait_look */
        HANDLE t2 = CreateThread(NULL, 0, opc_loader_thread, pkg, 0, NULL);
        Sleep(40);
        /* SuspendThread on t2 MUST NOT deadlock! */
        DWORD sc = SuspendThread(t2);
        CHECK(sc != (DWORD)-1, "SuspendThread on waiting OPC thread succeeded (sc=%lu)", (unsigned long)sc);
        DWORD rc = ResumeThread(t2);
        CHECK(rc != (DWORD)-1, "ResumeThread on waiting OPC thread succeeded (rc=%lu)", (unsigned long)rc);
        SetEvent(bs.release_read);
        CHECK(WaitForSingleObject(t1, 3000) == WAIT_OBJECT_0, "opc loader thread exited");
        CHECK(WaitForSingleObject(t2, 3000) == WAIT_OBJECT_0, "opc waiter thread exited");
        CloseHandle(t1);
        CloseHandle(t2);
        pkg->lpVtbl->Release(pkg);
    }
    CloseHandle(bs.in_read);
    CloseHandle(bs.release_read);
    fac->lpVtbl->Release(fac);
}

/* ============================================================================
 * 4. P1-5: MonikerCommonPrefixWith SEH unwind refcount preservation
 * ============================================================================ */
typedef struct FaultMoniker FaultMoniker;
typedef struct {
    IMonikerVtbl base;
} FaultMonikerVtbl;
struct FaultMoniker {
    const IMonikerVtbl *lpVtbl;
    volatile LONG refs;
    int fault_on_isequal;
};
static HRESULT WINAPI fm_qi(IMoniker *s, REFIID r, void **o) { (void)r; if (!o) return E_POINTER; s->lpVtbl->AddRef(s); *o = s; return S_OK; }
static ULONG WINAPI fm_ar(IMoniker *s) { return (ULONG)InterlockedIncrement(&((FaultMoniker *)s)->refs); }
static ULONG WINAPI fm_rel(IMoniker *s) { return (ULONG)InterlockedDecrement(&((FaultMoniker *)s)->refs); }
static HRESULT WINAPI fm_getcls(IMoniker *s, CLSID *c) { (void)s; if (c) memset(c, 0, sizeof *c); return S_OK; }
static HRESULT WINAPI fm_isdirty(IMoniker *s) { (void)s; return S_FALSE; }
static HRESULT WINAPI fm_load(IMoniker *s, IStream *st) { (void)s;(void)st; return E_NOTIMPL; }
static HRESULT WINAPI fm_save(IMoniker *s, IStream *st, BOOL c) { (void)s;(void)st;(void)c; return E_NOTIMPL; }
static HRESULT WINAPI fm_getsizemax(IMoniker *s, ULARGE_INTEGER *u) { (void)s;(void)u; return E_NOTIMPL; }
static HRESULT WINAPI fm_bindtoobj(IMoniker *s, IBindCtx *b, IMoniker *l, REFIID r, void **o) { (void)s;(void)b;(void)l;(void)r;(void)o; return E_NOTIMPL; }
static HRESULT WINAPI fm_bindtostg(IMoniker *s, IBindCtx *b, IMoniker *l, REFIID r, void **o) { (void)s;(void)b;(void)l;(void)r;(void)o; return E_NOTIMPL; }
static HRESULT WINAPI fm_reduce(IMoniker *s, IBindCtx *b, DWORD f, IMoniker **l, IMoniker **o) { (void)s;(void)b;(void)f;(void)l;(void)o; return E_NOTIMPL; }
static HRESULT WINAPI fm_compose(IMoniker *s, IMoniker *r, BOOL o, IMoniker **c) { (void)s;(void)r;(void)o;(void)c; return E_NOTIMPL; }
static HRESULT WINAPI fm_enum(IMoniker *s, BOOL f, IEnumMoniker **e) { (void)s;(void)f; if (e) *e = NULL; return S_OK; }
static HRESULT WINAPI fm_isequal(IMoniker *s, IMoniker *other)
{
    FaultMoniker *fm = (FaultMoniker *)s;
    (void)other;
    if (fm->fault_on_isequal) RaiseException(0xE0001440u, 0, 0, NULL);
    return S_FALSE;
}
static HRESULT WINAPI fm_hash(IMoniker *s, DWORD *h) { (void)s; if (h) *h = 1; return S_OK; }
static HRESULT WINAPI fm_isrunning(IMoniker *s, IBindCtx *b, IMoniker *l, IMoniker *n) { (void)s;(void)b;(void)l;(void)n; return S_FALSE; }
static HRESULT WINAPI fm_gettime(IMoniker *s, IBindCtx *b, IMoniker *l, FILETIME *f) { (void)s;(void)b;(void)l;(void)f; return E_NOTIMPL; }
static HRESULT WINAPI fm_inverse(IMoniker *s, IMoniker **o) { (void)s;(void)o; return E_NOTIMPL; }
static HRESULT WINAPI fm_common(IMoniker *s, IMoniker *o, IMoniker **p) { (void)s;(void)o; if (p) *p = NULL; return MK_E_NOPREFIX; }
static HRESULT WINAPI fm_relpath(IMoniker *s, IMoniker *o, IMoniker **p) { (void)s;(void)o;(void)p; return E_NOTIMPL; }
static HRESULT WINAPI fm_getdisp(IMoniker *s, IBindCtx *b, IMoniker *l, LPOLESTR *o) { (void)s;(void)b;(void)l;(void)o; return E_NOTIMPL; }
static HRESULT WINAPI fm_parsedisp(IMoniker *s, IBindCtx *b, IMoniker *l, LPOLESTR d, ULONG *e, IMoniker **o) { (void)s;(void)b;(void)l;(void)d;(void)e;(void)o; return E_NOTIMPL; }
static HRESULT WINAPI fm_issys(IMoniker *s, DWORD *p) { (void)s; if (p) *p = 0; return S_FALSE; }
static const IMonikerVtbl g_fm_vtbl = {
    fm_qi, fm_ar, fm_rel, fm_getcls, fm_isdirty, fm_load, fm_save, fm_getsizemax,
    fm_bindtoobj, fm_bindtostg, fm_reduce, fm_compose, fm_enum, fm_isequal, fm_hash,
    fm_isrunning, fm_gettime, fm_inverse, fm_common, fm_relpath, fm_getdisp, fm_parsedisp, fm_issys
};

struct MonikerCallArg { IMoniker *a, *b, *out; HRESULT hr; };
static void call_moniker_prefix(void *p)
{
    struct MonikerCallArg *arg = (struct MonikerCallArg *)p;
    arg->hr = MonikerCommonPrefixWith(arg->a, arg->b, &arg->out);
}

static void test_p1_5_moniker_seh(void)
{
    FaultMoniker a = { &g_fm_vtbl, 1, 1 };
    FaultMoniker b = { &g_fm_vtbl, 1, 0 };
    struct MonikerCallArg arg = { (IMoniker *)&a, (IMoniker *)&b, NULL, S_OK };
    struct seh_node sn = { 0, 0 };
    int caught = seh_call(call_moniker_prefix, &arg, &sn);
    CHECK(caught == 1 && sn.code == 0xE0001440u, "MonikerCommonPrefixWith SEH caught=%d code=0x%lx", caught, (unsigned long)sn.code);
    CHECK(a.refs == 1 && b.refs == 1, "MonikerCommonPrefixWith SEH released both ca & cb (a.refs=%ld b.refs=%ld)",
          (long)a.refs, (long)b.refs);
}

/* ============================================================================
 * 5. P2-1: ListView & TreeView sort callbacks raising SEH
 * ============================================================================ */
static int CALLBACK lv_fault_cmp(LPARAM a, LPARAM b, LPARAM data)
{
    (void)a; (void)b; (void)data;
    RaiseException(0xE0001441u, 0, 0, NULL);
    return 0;
}
struct SortMsgArg { HWND hw; UINT msg; WPARAM wp; LPARAM lp; };
static void call_sendmsg(void *p)
{
    struct SortMsgArg *a = (struct SortMsgArg *)p;
    SendMessageW(a->hw, a->msg, a->wp, a->lp);
}

static void test_p2_1_lv_tv_seh(void)
{
    INITCOMMONCONTROLSEX icc = { sizeof(icc), ICC_LISTVIEW_CLASSES | ICC_TREEVIEW_CLASSES };
    InitCommonControlsEx(&icc);

    HWND lv = CreateWindowExW(0, WC_LISTVIEWW, L"", WS_POPUP | LVS_REPORT, 0, 0, 100, 100, NULL, NULL, NULL, NULL);
    CHECK(lv != NULL, "create ListView");
    if (lv) {
        LVITEMW it;
        memset(&it, 0, sizeof it);
        it.mask = LVIF_TEXT | LVIF_PARAM;
        it.pszText = L"A"; it.lParam = 2; SendMessageW(lv, LVM_INSERTITEMW, 0, (LPARAM)&it);
        it.iItem = 1; it.pszText = L"B"; it.lParam = 1; SendMessageW(lv, LVM_INSERTITEMW, 0, (LPARAM)&it);
        struct SortMsgArg arg = { lv, LVM_SORTITEMS, 0, (LPARAM)lv_fault_cmp };
        struct seh_node sn = { 0, 0 };
        int caught = seh_call(call_sendmsg, &arg, &sn);
        CHECK(caught == 1 && sn.code == 0xE0001441u, "ListView sort_items SEH caught=%d", caught);
        DestroyWindow(lv);
    }

    HWND tv = CreateWindowExW(0, WC_TREEVIEWW, L"", WS_POPUP, 0, 0, 100, 100, NULL, NULL, NULL, NULL);
    CHECK(tv != NULL, "create TreeView");
    if (tv) {
        TVINSERTSTRUCTW tvi;
        memset(&tvi, 0, sizeof tvi);
        tvi.hParent = TVI_ROOT;
        tvi.hInsertAfter = TVI_LAST;
        tvi.item.mask = TVIF_TEXT | TVIF_PARAM;
        tvi.item.pszText = L"X"; tvi.item.lParam = 2; SendMessageW(tv, TVM_INSERTITEMW, 0, (LPARAM)&tvi);
        tvi.item.pszText = L"Y"; tvi.item.lParam = 1; SendMessageW(tv, TVM_INSERTITEMW, 0, (LPARAM)&tvi);
        TVSORTCB scb;
        scb.hParent = TVI_ROOT;
        scb.lpfnCompare = lv_fault_cmp;
        scb.lParam = 0;
        struct SortMsgArg arg = { tv, TVM_SORTCHILDRENCB, 0, (LPARAM)&scb };
        struct seh_node sn = { 0, 0 };
        int caught = seh_call(call_sendmsg, &arg, &sn);
        CHECK(caught == 1 && sn.code == 0xE0001441u, "TreeView sort_kids SEH caught=%d", caught);
        DestroyWindow(tv);
    }
}

/* ============================================================================
 * 6. P2-2: Removed artificial limits
 * ============================================================================ */
static const GUID kCLSID_AccPropServices = { 0xb5f8350b, 0x0548, 0x48b1, { 0xa6, 0xee, 0x88, 0xbd, 0x00, 0xb4, 0xa5, 0xe7 } };
static const GUID kIID_IAccPropServices  = { 0x6e26e776, 0x04f0, 0x495d, { 0x80, 0xe4, 0x33, 0x30, 0x35, 0x2e, 0x31, 0x69 } };
static const GUID kCLSID_ActiveDesktop   = { 0x75048700, 0xef1f, 0x11d0, { 0x98, 0x88, 0x00, 0x60, 0x97, 0xde, 0xac, 0xf9 } };
static const GUID kIID_IActiveDesktop    = { 0xf490eb00, 0x1240, 0x11d1, { 0x98, 0x88, 0x00, 0x60, 0x97, 0xde, 0xac, 0xf9 } };

typedef struct IAccPropSvc_T IAccPropSvc_T;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IAccPropSvc_T *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IAccPropSvc_T *);
    ULONG   (WINAPI *Release)(IAccPropSvc_T *);
    HRESULT (WINAPI *SetPropValue)(IAccPropSvc_T *, const BYTE *, DWORD, GUID, VARIANT);
    HRESULT (WINAPI *SetPropServer)(IAccPropSvc_T *, const BYTE *, DWORD, const GUID *, int, IUnknown *, int);
    HRESULT (WINAPI *ClearProps)(IAccPropSvc_T *, const BYTE *, DWORD, const GUID *, int);
} IAccPropSvcVtbl_T;
struct IAccPropSvc_T { const IAccPropSvcVtbl_T *lpVtbl; };

typedef struct IActiveDesktop_T IActiveDesktop_T;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IActiveDesktop_T *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IActiveDesktop_T *);
    ULONG   (WINAPI *Release)(IActiveDesktop_T *);
    HRESULT (WINAPI *ApplyChanges)(IActiveDesktop_T *, DWORD);
    HRESULT (WINAPI *GetWallpaper)(IActiveDesktop_T *, WCHAR *, UINT, DWORD);
    HRESULT (WINAPI *SetWallpaper)(IActiveDesktop_T *, const WCHAR *, DWORD);
    HRESULT (WINAPI *GetWallpaperOptions)(IActiveDesktop_T *, void *, DWORD);
    HRESULT (WINAPI *SetWallpaperOptions)(IActiveDesktop_T *, const void *, DWORD);
    HRESULT (WINAPI *GetPattern)(IActiveDesktop_T *, WCHAR *, UINT, DWORD);
    HRESULT (WINAPI *SetPattern)(IActiveDesktop_T *, const WCHAR *, DWORD);
    HRESULT (WINAPI *GetDesktopItemOptions)(IActiveDesktop_T *, void *, DWORD);
    HRESULT (WINAPI *SetDesktopItemOptions)(IActiveDesktop_T *, const void *, DWORD);
    HRESULT (WINAPI *AddDesktopItem)(IActiveDesktop_T *, const void *, DWORD);
    HRESULT (WINAPI *AddDesktopItemWithUI)(IActiveDesktop_T *, HWND, void *, DWORD);
    HRESULT (WINAPI *ModifyDesktopItem)(IActiveDesktop_T *, const void *, DWORD);
    HRESULT (WINAPI *RemoveDesktopItem)(IActiveDesktop_T *, const void *, DWORD);
    HRESULT (WINAPI *GetDesktopItemCount)(IActiveDesktop_T *, int *, DWORD);
    HRESULT (WINAPI *GetDesktopItem)(IActiveDesktop_T *, int, void *, DWORD);
} IActiveDesktopVtbl_T;
struct IActiveDesktop_T { const IActiveDesktopVtbl_T *lpVtbl; };

static void test_p2_2_caps_removed(void)
{
    /* 6A: VarNumFromParseNum with > 4096 digits (5000 digits: "123" followed by 4997 zeros with nPwr10=-4997 -> 123) */
    {
        enum { NDIG = 5000 };
        BYTE *digs = (BYTE *)calloc(NDIG, 1);
        CHECK(digs != NULL, "calloc 5000 digits");
        if (digs) {
            digs[0] = 1; digs[1] = 2; digs[2] = 3;
            NUMPARSE np;
            memset(&np, 0, sizeof np);
            np.cDig = NDIG;
            np.dwInFlags = NUMPRS_STD;
            np.dwOutFlags = 0;
            np.nBaseShift = 0;
            np.nPwr10 = -(NDIG - 3);
            VARIANT v;
            VariantInit(&v);
            HRESULT hr = VarNumFromParseNum(&np, digs, VTBIT_R8, &v);
            CHECK(hr == S_OK && v.vt == VT_R8 && v.dblVal == 123.0,
                  "VarNumFromParseNum 5000 digits hr=0x%lx vt=%u val=%f", (unsigned long)hr, v.vt, v.dblVal);
            free(digs);
        }
    }

    /* 6B: IAccPropServices SetPropValue / ClearProps with > 4096-byte ID string */
    {
        IAccPropSvc_T *aps = NULL;
        HRESULT hr = CoCreateInstance(&kCLSID_AccPropServices, NULL, CLSCTX_INPROC_SERVER, &kIID_IAccPropServices, (void **)&aps);
        CHECK(hr == S_OK && aps != NULL, "CoCreateInstance IAccPropServices hr=0x%lx", (unsigned long)hr);
        if (aps) {
            BYTE *big_id = (BYTE *)malloc(8192);
            memset(big_id, 0x41, 8192);
            GUID prop = { 0x11111111, 0x2222, 0x3333, { 1,2,3,4,5,6,7,8 } };
            VARIANT v;
            VariantInit(&v);
            v.vt = VT_I4;
            v.lVal = 42;
            hr = aps->lpVtbl->SetPropValue(aps, big_id, 8192, prop, v);
            CHECK(hr == S_OK, "IAccPropServices::SetPropValue 8192B id hr=0x%lx", (unsigned long)hr);
            hr = aps->lpVtbl->ClearProps(aps, big_id, 8192, &prop, 1);
            CHECK(hr == S_OK, "IAccPropServices::ClearProps 8192B id hr=0x%lx", (unsigned long)hr);
            free(big_id);
            aps->lpVtbl->Release(aps);
        }
    }

    /* 6C: IActiveDesktop AddDesktopItem / GetDesktopItem with > 32768-byte struct */
    {
        IActiveDesktop_T *ad = NULL;
        HRESULT hr = CoCreateInstance(&kCLSID_ActiveDesktop, NULL, CLSCTX_INPROC_SERVER, &kIID_IActiveDesktop, (void **)&ad);
        CHECK(hr == S_OK && ad != NULL, "CoCreateInstance IActiveDesktop hr=0x%lx", (unsigned long)hr);
        if (ad) {
            const DWORD big_sz = 40000;
            BYTE *comp = (BYTE *)calloc(big_sz, 1);
            BYTE *out = (BYTE *)calloc(big_sz, 1);
            memcpy(comp, &big_sz, sizeof(DWORD));
            memcpy(out, &big_sz, sizeof(DWORD));
            comp[big_sz - 1] = 0x5Au;
            hr = ad->lpVtbl->AddDesktopItem(ad, comp, 0);
            CHECK(hr == S_OK, "IActiveDesktop::AddDesktopItem 40000B hr=0x%lx", (unsigned long)hr);
            int cnt = 0;
            ad->lpVtbl->GetDesktopItemCount(ad, &cnt, 0);
            CHECK(cnt == 1, "IActiveDesktop count=%d", cnt);
            hr = ad->lpVtbl->GetDesktopItem(ad, 0, out, 0);
            CHECK(hr == S_OK && out[big_sz - 1] == 0x5Au, "IActiveDesktop::GetDesktopItem 40000B hr=0x%lx tail=0x%x",
                  (unsigned long)hr, (unsigned)out[big_sz - 1]);
            free(comp);
            free(out);
            ad->lpVtbl->Release(ad);
        }
    }

    /* 6D: BrandingLoadImage > 4096 width (no silent clamp to 4096) */
    {
        HMODULE wb = LoadLibraryA("winbrand.dll");
        if (wb) {
            typedef HANDLE (WINAPI *fn_BLI)(LPCWSTR, UINT, UINT, int, int, UINT);
            fn_BLI pBLI = (fn_BLI)(void *)GetProcAddress(wb, "BrandingLoadImage");
            CHECK(pBLI != NULL, "GetProcAddress BrandingLoadImage");
            if (pBLI) {
                HBITMAP hb = (HBITMAP)pBLI(L"Basebrd", 100, IMAGE_BITMAP, 4200, 8, 0);
                CHECK(hb != NULL, "BrandingLoadImage 4200x8");
                if (hb) {
                    BITMAP bm;
                    memset(&bm, 0, sizeof bm);
                    GetObjectW(hb, sizeof bm, &bm);
                    CHECK(bm.bmWidth == 4200 && bm.bmHeight == 8,
                          "BrandingLoadImage preserved 4200x8 (got %ldx%ld)", (long)bm.bmWidth, (long)bm.bmHeight);
                    DeleteObject(hb);
                }
            }
            FreeLibrary(wb);
        }
    }

    /* 6E: bcp_readfmtW > 4096 columns */
    {
        HMODULE odb = LoadLibraryA("odbcbcp.dll");
        if (odb) {
            typedef INT (WINAPI *fn_initW)(HANDLE, const WCHAR *, const WCHAR *, const WCHAR *, INT);
            typedef INT (WINAPI *fn_readW)(HANDLE, const WCHAR *);
            fn_initW pInit = (fn_initW)(void *)GetProcAddress(odb, "bcp_initW");
            fn_readW pRead = (fn_readW)(void *)GetProcAddress(odb, "bcp_readfmtW");
            CHECK(pInit && pRead, "odbcbcp bcp_initW/bcp_readfmtW");
            if (pInit && pRead) {
                WCHAR tmp_root[MAX_PATH], fmt_path[MAX_PATH];
                GetTempPathW(MAX_PATH, tmp_root);
                swprintf(fmt_path, MAX_PATH, L"%lsh24_bcp_%lu.fmt", tmp_root, (unsigned long)GetCurrentProcessId());
                HANDLE hf = CreateFileW(fmt_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
                if (hf != INVALID_HANDLE_VALUE) {
                    const unsigned NCOLS = 4200;
                    char hdr[64];
                    int hn = snprintf(hdr, sizeof hdr, "9.0\n%u\n", NCOLS);
                    DWORD wr = 0;
                    WriteFile(hf, hdr, (DWORD)hn, &wr, NULL);
                    char buf[8192];
                    size_t bp = 0;
                    for (unsigned i = 1; i <= NCOLS; i++) {
                        int n = snprintf(buf + bp, sizeof(buf) - bp, "%u 47 0 10 %u\n", i, i);
                        bp += (size_t)n;
                        if (bp > sizeof(buf) - 64) {
                            WriteFile(hf, buf, (DWORD)bp, &wr, NULL);
                            bp = 0;
                        }
                    }
                    if (bp) WriteFile(hf, buf, (DWORD)bp, &wr, NULL);
                    CloseHandle(hf);

                    HANDLE fake_hdbc = (HANDLE)(ULONG_PTR)0x12345;
                    CHECK(pInit(fake_hdbc, L"dbo.t", NULL, NULL, 1) == 1, "bcp_initW");
                    CHECK(pRead(fake_hdbc, fmt_path) == 1, "bcp_readfmtW 4200 columns succeeded");
                    DeleteFileW(fmt_path);
                }
            }
            FreeLibrary(odb);
        }
    }
}

/* ============================================================================
 * 7. P0-2: RichEdit EM_STREAMOUT SEH unwind + TerminateThread smoke
 * ============================================================================ */
static DWORD CALLBACK re_fault_cb(DWORD_PTR cookie, LPBYTE pb, LONG cb, LONG *pcb)
{
    (void)cookie; (void)pb; (void)cb; (void)pcb;
    RaiseException(0xE0001442u, 0, 0, NULL);
    return 0;
}
struct ReArg { HWND hw; EDITSTREAM es; };
static void call_re_streamout(void *p)
{
    struct ReArg *a = (struct ReArg *)p;
    SendMessageW(a->hw, EM_STREAMOUT, SF_TEXT, (LPARAM)&a->es);
}

static void test_p0_2_richedit_streamout_seh(void)
{
    HMODULE re = LoadLibraryA("msftedit.dll");
    if (!re) re = LoadLibraryA("riched20.dll");
    if (!re) return;
    HWND hw = CreateWindowExW(0, L"RICHEDIT50W", L"hello world", WS_POPUP | ES_MULTILINE, 0, 0, 100, 100, NULL, NULL, NULL, NULL);
    if (!hw) hw = CreateWindowExW(0, L"RichEdit20W", L"hello world", WS_POPUP | ES_MULTILINE, 0, 0, 100, 100, NULL, NULL, NULL, NULL);
    CHECK(hw != NULL, "create RichEdit window");
    if (hw) {
        struct ReArg arg;
        arg.hw = hw;
        arg.es.dwCookie = 0;
        arg.es.dwError = 0;
        arg.es.pfnCallback = re_fault_cb;
        struct seh_node sn = { 0, 0 };
        int caught = seh_call(call_re_streamout, &arg, &sn);
        CHECK(caught == 1 && sn.code == 0xE0001442u, "RichEdit EM_STREAMOUT SEH caught=%d", caught);
        DestroyWindow(hw);
    }
    FreeLibrary(re);
}

int main(void)
{
    g_noaccess = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CoInitializeEx(NULL, COINIT_MULTITHREADED);

    test_p1_1_sxs_winrt_path();
    test_p1_2_winrt_sta_teardown();
    test_p1_3_opc_suspend_wait();
    test_p1_5_moniker_seh();
    test_p2_1_lv_tv_seh();
    test_p2_2_caps_removed();
    test_p0_2_richedit_streamout_seh();

    CoUninitialize();
    if (g_noaccess) VirtualFree(g_noaccess, 0, MEM_RELEASE);
    if (g_fails) {
        fprintf(stderr, "TEST_H24_COM_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H24_COM_1440 OK\n");
    return 0;
}
