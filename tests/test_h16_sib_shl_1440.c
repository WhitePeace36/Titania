/*
 * Regression test for Hunt-16 SIB-H16IO-27 (d3d10, dx8vb), SIB-H16IO-22 (shell32_pidl, shell_ext),
 * SIB-H16IO-15 (shell_ext AgileRef::Resolve exit condwait), SIB-H16CB-29 (shell32_ui ShellFolderViewImpl),
 * H16O-13 (amd_adl), H16O-14 (amd_gpu), and H16O-15 (gamingtcui).
 */
#define CINTERFACE
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <objbase.h>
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

#define H16_EXC 0xE0001644u

struct seh_node {
    DWORD want_code;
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
    if (r->ExceptionCode != n->want_code) return ExceptionContinueSearch;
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
    if (r->ExceptionCode != f->n->want_code) return ExceptionContinueSearch;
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

static void *alloc_page(void)
{
    return VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
}
static void protect_noaccess(void *p)
{
    DWORD old = 0;
    VirtualProtect(p, 4096, PAGE_NOACCESS, &old);
}
static void protect_rw(void *p)
{
    DWORD old = 0;
    VirtualProtect(p, 4096, PAGE_READWRITE, &old);
}

/* ============================================================================
 * 1. SIB-H16CB-29: shell32_ui.cpp ShellFolderViewImpl::GetItemObject(IDispatch)
 *    unwrapped stack tt::ComBox<IUnknown> SEH unwind refcount leak
 * ============================================================================ */
static const GUID kIID_IShellView = { 0x000214e3, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IShellFolderView = { 0x37a378c0, 0xf82d, 0x11ce, { 0xae,0x65,0x08,0x00,0x2b,0x2e,0x12,0x62 } };
static const GUID kIID_IDispatch = { 0x00020400, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };

typedef struct MockDisp {
    const void *lpVtbl;
    volatile LONG refs;
    int throw_on_addref;
} MockDisp;

static HRESULT WINAPI mdisp_qi(MockDisp *s, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &kIID_IDispatch)) {
        InterlockedIncrement(&s->refs);
        *out = s;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI mdisp_addref(MockDisp *s)
{
    if (s->throw_on_addref) RaiseException(H16_EXC, 0, 0, NULL);
    return (ULONG)InterlockedIncrement(&s->refs);
}
static ULONG WINAPI mdisp_release(MockDisp *s)
{
    return (ULONG)InterlockedDecrement(&s->refs);
}
static const void *kMockDispVtbl[] = { mdisp_qi, mdisp_addref, mdisp_release };

typedef struct {
    IUnknown *sv;
    void *out;
} GetItemObjArg;

static void call_get_item_obj(void *p)
{
    GetItemObjArg *a = (GetItemObjArg *)p;
    typedef HRESULT (WINAPI *pGetItemObject)(void *, UINT, REFIID, void **);
    void **vt = *(void ***)a->sv;
    ((pGetItemObject)vt[15])(a->sv, 0 /* SVGIO_BACKGROUND */, &kIID_IDispatch, &a->out);
}

static void test_shell32_ui_combox_seh(HMODULE sh32)
{
    typedef HRESULT (WINAPI *pSHCreateShellFolderView)(const void *, void **);
    typedef HRESULT (WINAPI *pSHGetDesktopFolder)(void **);
    pSHCreateShellFolderView fnCreate = (pSHCreateShellFolderView)GetProcAddress(sh32, "SHCreateShellFolderView");
    pSHGetDesktopFolder fnDesk = (pSHGetDesktopFolder)GetProcAddress(sh32, "SHGetDesktopFolder");
    CHECK(fnCreate != NULL && fnDesk != NULL, "SHCreateShellFolderView/SHGetDesktopFolder exports");
    if (!fnCreate || !fnDesk) return;

    IUnknown *desk = NULL;
    HRESULT hr = fnDesk((void **)&desk);
    CHECK(SUCCEEDED(hr) && desk != NULL, "SHGetDesktopFolder hr=0x%08lx", (unsigned long)hr);
    if (FAILED(hr) || !desk) return;

    struct { UINT cbSize; void *pshf; void *psvOuter; void *psfvcb; } sfv_create = { 0 };
    sfv_create.cbSize = sizeof(sfv_create);
    sfv_create.pshf = desk;
    IUnknown *sv = NULL;
    hr = fnCreate(&sfv_create, (void **)&sv);
    IUnknown_Release(desk);
    CHECK(SUCCEEDED(hr) && sv != NULL, "SHCreateShellFolderView hr=0x%08lx", (unsigned long)hr);
    if (FAILED(hr) || !sv) return;

    IUnknown *sfv = NULL;
    hr = IUnknown_QueryInterface(sv, &kIID_IShellFolderView, (void **)&sfv);
    CHECK(SUCCEEDED(hr) && sfv != NULL, "QI IShellFolderView hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && sfv) {
        typedef HRESULT (WINAPI *pSetAutomationObject)(void *, IUnknown *);
        void **sfv_vt = *(void ***)sfv;
        MockDisp md = { kMockDispVtbl, 1, 0 };
        hr = ((pSetAutomationObject)sfv_vt[30])(sfv, (IUnknown *)&md);
        CHECK(SUCCEEDED(hr) && md.refs == 2, "SetAutomationObject hr=0x%08lx refs=%ld", (unsigned long)hr, (long)md.refs);

        /* Trigger SEH unwind inside com_addref_safe(cur.get()) in GetItemObject */
        md.throw_on_addref = 1;
        GetItemObjArg arg = { sv, NULL };
        struct seh_node sn = { H16_EXC, 0 };
        int caught = seh_call(call_get_item_obj, &arg, &sn);
        CHECK(caught == 1 && sn.code == H16_EXC, "GetItemObject SEH caught=%d code=0x%08lx", caught, (unsigned long)sn.code);

        md.throw_on_addref = 0;
        hr = ((pSetAutomationObject)sfv_vt[30])(sfv, NULL);
        CHECK(SUCCEEDED(hr), "SetAutomationObject(NULL) hr=0x%08lx", (unsigned long)hr);
        CHECK(md.refs == 1, "SIB-H16CB-29: ComBox ref leaked on SEH unwind (refs=%ld, want 1)", (long)md.refs);
        IUnknown_Release(sfv);
    }
    IUnknown_Release(sv);
}

/* ============================================================================
 * 2. SIB-H16IO-15: shell_ext.cpp AgileRef::Resolve exit condwait hang
 * ============================================================================ */
typedef struct IAgileReference_t {
    const struct IAgileReference_vtbl *lpVtbl;
} IAgileReference_t;
struct IAgileReference_vtbl {
    HRESULT (WINAPI *QueryInterface)(IAgileReference_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IAgileReference_t *);
    ULONG   (WINAPI *Release)(IAgileReference_t *);
    HRESULT (WINAPI *Resolve)(IAgileReference_t *, REFIID, void **);
};

static volatile IAgileReference_t *g_exit_agile = NULL;
static volatile int g_exit_active = 0;

static void NTAPI tls_exit_cb(PVOID dll, DWORD reason, PVOID res)
{
    (void)dll; (void)res;
    if (reason == DLL_PROCESS_DETACH && g_exit_active && g_exit_agile) {
        IAgileReference_t *ar = (IAgileReference_t *)g_exit_agile;
        void *p = NULL;
        /* Must NOT hang when another thread is frozen holding marshaling=true */
        HRESULT hr = ar->lpVtbl->Resolve(ar, &IID_IUnknown, &p);
        if (SUCCEEDED(hr) && p) IUnknown_Release((IUnknown *)p);
        g_exit_active = 0;
    }
}

#ifdef __x86_64__
__attribute__((section(".CRT$XLB"), used))
PIMAGE_TLS_CALLBACK p_tls_exit_cb = tls_exit_cb;
#else
__attribute__((section(".CRT$XLB"), used))
PIMAGE_TLS_CALLBACK p_tls_exit_cb = tls_exit_cb;
#endif

static const GUID kIID_IMarshal = { 0x00000003, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static HANDLE g_marshal_entered = NULL;
static HANDLE g_marshal_release = NULL;

typedef struct SlowMarshalObj {
    const void *lpVtbl;
    volatile LONG refs;
} SlowMarshalObj;

static HRESULT WINAPI sm_qi(SlowMarshalObj *s, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualGUID(riid, &IID_IUnknown)) {
        InterlockedIncrement(&s->refs);
        *out = s;
        return S_OK;
    }
    if (IsEqualGUID(riid, &kIID_IMarshal)) {
        /* Called during CoMarshalInterface inside AgileRef::Resolve while marshaling==true */
        if (g_marshal_entered) SetEvent(g_marshal_entered);
        if (g_marshal_release) WaitForSingleObject(g_marshal_release, INFINITE);
        return E_NOINTERFACE;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI sm_addref(SlowMarshalObj *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI sm_release(SlowMarshalObj *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static const void *kSlowMarshalVtbl[] = { sm_qi, sm_addref, sm_release };

static DWORD WINAPI mta_resolve_thread(void *arg)
{
    IAgileReference_t *ar = (IAgileReference_t *)arg;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    void *p = NULL;
    ar->lpVtbl->Resolve(ar, &IID_IUnknown, &p);
    if (p) IUnknown_Release((IUnknown *)p);
    CoUninitialize();
    return 0;
}

static DWORD WINAPI exit_caller_thread(void *arg)
{
    (void)arg;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    g_exit_active = 1;
    ExitProcess(0);
    return 0;
}

static int run_agile_exit_child(void)
{
    HMODULE ole = LoadLibraryA("ole32.dll");
    if (!ole) return 10;
    typedef HRESULT (WINAPI *pRoGetAgileReference)(int, REFIID, IUnknown *, void **);
    pRoGetAgileReference fnGet = (pRoGetAgileReference)GetProcAddress(ole, "RoGetAgileReference");
    if (!fnGet) return 11;

    /* Initialize MTA so ContextCallback is not blocked on STA message pump, and Resolve runs marshal directly */
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    g_marshal_entered = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_marshal_release = CreateEventA(NULL, TRUE, FALSE, NULL);

    static SlowMarshalObj obj = { kSlowMarshalVtbl, 1 };
    IAgileReference_t *ar = NULL;
    /* AGILEREFERENCE_DELAYEDMARSHAL (1) defers marshaling until Resolve() */
    HRESULT hr = fnGet(1, &IID_IUnknown, (IUnknown *)&obj, (void **)&ar);
    if (FAILED(hr) || !ar) return 12;

    HANDLE th = CreateThread(NULL, 0, mta_resolve_thread, ar, 0, NULL);
    if (!th) return 13;
    if (WaitForSingleObject(g_marshal_entered, 3000) != WAIT_OBJECT_0) return 14;

    /* Now mta_resolve_thread holds marshaling=true. Call ExitProcess from a 3rd thread (tid != origin_tid)
     * so tls_exit_cb runs Resolve() on a non-origin thread and hits the marshaling condwait! */
    g_exit_agile = ar;
    HANDLE th_exit = CreateThread(NULL, 0, exit_caller_thread, NULL, 0, NULL);
    if (!th_exit) return 15;
    WaitForSingleObject(th_exit, INFINITE);
    return 0;
}

static void test_shell_ext_agile_exit(void)
{
    char exe[MAX_PATH];
    DWORD n = GetModuleFileNameA(NULL, exe, MAX_PATH);
    CHECK(n > 0 && n < MAX_PATH, "GetModuleFileNameA");
    if (!n) return;
    char cmd[MAX_PATH + 32];
    snprintf(cmd, sizeof(cmd), "\"%s\" --agile-exit", exe);
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    memset(&pi, 0, sizeof(pi));
    si.cb = sizeof(si);
    BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    CHECK(ok, "CreateProcess --agile-exit");
    if (!ok) return;
    DWORD w = WaitForSingleObject(pi.hProcess, 4000);
    DWORD code = 999;
    if (w == WAIT_OBJECT_0) GetExitCodeProcess(pi.hProcess, &code);
    else TerminateProcess(pi.hProcess, 99);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    CHECK(w == WAIT_OBJECT_0 && code == 0, "SIB-H16IO-15: AgileRef::Resolve ExitProcess child w=%lu code=%lu",
          (unsigned long)w, (unsigned long)code);
}

/* ============================================================================
 * 3. SIB-H16IO-22: shell_ext.cpp RoGetAgileReference & AssocGetDetailsOfPropKey
 * ============================================================================ */
static const GUID kIID_IAgileObject = { 0x94ea2b94, 0xe9cc, 0x49e0, { 0xc0,0xff,0xee,0x64,0xca,0x8f,0x5b,0x90 } };
static const GUID kIID_IShellFolder2 = { 0x93f2f68c, 0x1d1b, 0x11d3, { 0xa3,0x0e,0x00,0xc0,0x4f,0x79,0xab,0xd1 } };

typedef struct ProtectOnQIObj {
    const void *lpVtbl;
    volatile LONG refs;
    void *page_to_protect;
    const GUID *trigger_iid;
} ProtectOnQIObj;

static HRESULT WINAPI pq_qi(ProtectOnQIObj *s, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (s->trigger_iid && IsEqualGUID(riid, s->trigger_iid) && s->page_to_protect) {
        protect_noaccess(s->page_to_protect);
        return E_NOINTERFACE;
    }
    if (IsEqualGUID(riid, &IID_IUnknown)) {
        InterlockedIncrement(&s->refs);
        *out = s;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI pq_addref(ProtectOnQIObj *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI pq_release(ProtectOnQIObj *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static const void *kProtectOnQIVtbl[] = { pq_qi, pq_addref, pq_release };

typedef struct MockSF2 {
    const void *lpVtbl;
    volatile LONG refs;
    void *page_to_protect;
} MockSF2;

static HRESULT WINAPI sf2_qi(MockSF2 *s, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &kIID_IShellFolder2)) {
        InterlockedIncrement(&s->refs);
        *out = s;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI sf2_addref(MockSF2 *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI sf2_release(MockSF2 *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI sf2_stub(void *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI sf2_get_details_ex(MockSF2 *s, const void *pidl, const void *pkey, void *pv)
{
    (void)pidl; (void)pkey; (void)pv;
    if (s->page_to_protect) protect_noaccess(s->page_to_protect);
    return S_OK;
}
static const void *kMockSF2Vtbl[18] = {
    sf2_qi, sf2_addref, sf2_release,
    sf2_stub, sf2_stub, sf2_stub, sf2_stub, sf2_stub, sf2_stub, sf2_stub, sf2_stub, sf2_stub, sf2_stub,
    sf2_stub, sf2_stub, sf2_stub, sf2_stub, sf2_get_details_ex
};

static void test_shell_ext_postio(HMODULE sh32)
{
    HMODULE ole = LoadLibraryA("ole32.dll");
    typedef HRESULT (WINAPI *pRoGetAgileReference)(int, REFIID, IUnknown *, void **);
    pRoGetAgileReference fnAgile = ole ? (pRoGetAgileReference)GetProcAddress(ole, "RoGetAgileReference") : NULL;
    CHECK(fnAgile != NULL, "RoGetAgileReference export");
    if (fnAgile) {
        void *page = alloc_page();
        CHECK(page != NULL, "alloc_page agile");
        if (page) {
            ProtectOnQIObj obj = { kProtectOnQIVtbl, 1, page, &kIID_IAgileObject };
            HRESULT hr = fnAgile(1 /* DELAYEDMARSHAL */, &IID_IUnknown, (IUnknown *)&obj, (void **)page);
            CHECK(FAILED(hr), "SIB-H16IO-22 RoGetAgileReference post-AppCall NOACCESS hr=0x%08lx", (unsigned long)hr);
            CHECK(obj.refs == 1, "SIB-H16IO-22 RoGetAgileReference leaked ref (refs=%ld, want 1)", (long)obj.refs);
            VirtualFree(page, 0, MEM_RELEASE);
        }
    }

    typedef HRESULT (WINAPI *pAssocGetDetailsOfPropKey)(void *, const void *, const void *, void *, BOOL *);
    pAssocGetDetailsOfPropKey fnAssoc = (pAssocGetDetailsOfPropKey)GetProcAddress(sh32, "AssocGetDetailsOfPropKey");
    CHECK(fnAssoc != NULL, "AssocGetDetailsOfPropKey export");
    if (fnAssoc) {
        void *page = alloc_page();
        CHECK(page != NULL, "alloc_page assoc");
        if (page) {
            MockSF2 sf2 = { kMockSF2Vtbl, 1, page };
            WORD pidl = 0;
            BYTE pkey[20] = { 0 };
            BYTE pv[32] = { 0 };
            HRESULT hr = fnAssoc(&sf2, &pidl, pkey, pv, (BOOL *)page);
            CHECK(hr == E_POINTER, "SIB-H16IO-22 AssocGetDetailsOfPropKey post-AppCall NOACCESS hr=0x%08lx", (unsigned long)hr);
            CHECK(sf2.refs == 1, "AssocGetDetailsOfPropKey refcount=%ld", (long)sf2.refs);
            VirtualFree(page, 0, MEM_RELEASE);
        }
    }
}

/* ============================================================================
 * 4. SIB-H16IO-22: shell32_pidl.cpp (Advise, Compare, ILLoadFromStreamEx,
 *    SHBindToFolderIDListParent, SHGetIDListFromObject)
 * ============================================================================ */
static const GUID kBHID_Transfer = { 0xd5e346a1, 0xf753, 0x4932, { 0xb4,0x03,0x45,0x74,0x80,0x0e,0x24,0x98 } };
static const GUID kIID_ITransferSource = { 0x00adb003, 0xbde9, 0x45c6, { 0x8e,0x29,0xd0,0x9f,0x93,0x53,0xe1,0x08 } };
static const GUID kIID_ITransferAdviseSink = { 0xd594d0d8, 0x8da7, 0x457b, { 0xb3,0xb4,0xce,0x5d,0xba,0xac,0x0b,0x88 } };
static const GUID kIID_IShellItem = { 0x43826d1e, 0xe718, 0x42ee, { 0xbc,0x55,0xa1,0xe2,0x61,0xc3,0x7b,0xfe } };
static const GUID kIID_IShellFolder = { 0x000214e6, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IParentAndItem = { 0xb3a4b685, 0xb685, 0x4805, { 0x99,0xd9,0x5d,0xea,0xd2,0x87,0x32,0x36 } };
static const GUID kBHID_EnumItems = { 0x94f60519, 0x2850, 0x4924, { 0xaa,0x5a,0xd1,0x5e,0x84,0x86,0x80,0x39 } };
static const GUID kIID_IEnumShellItems = { 0x70629033, 0xe363, 0x4a28, { 0xa5,0x67,0x0d,0xb7,0x80,0x06,0xe6,0xd7 } };
static const GUID kIID_IPersistFolder = { 0x000214ea, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kCLSID_TestNsExt = { 0x16441644, 0x2233, 0x4455, { 0x88,0x99,0xaa,0xbb,0xcc,0xdd,0xee,0x01 } };

typedef struct {
    UINT uType;
    union {
        WCHAR *pOleStr;
        UINT uOffset;
        char cStr[260];
    } u;
} STRRET_t;

typedef struct MockNsFolder {
    const void *lpVtbl;
    const void *lpPersistVtbl;
    volatile LONG refs;
    void *page_to_protect;
    int protect_on_enum;
    int protect_on_gdn;
    const WCHAR *gdn_text;
} MockNsFolder;

static MockNsFolder *mnsf_from_pf(void *p)
{
    return (MockNsFolder *)((char *)p - offsetof(MockNsFolder, lpPersistVtbl));
}
static HRESULT WINAPI mnsf_qi(MockNsFolder *s, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &kIID_IShellFolder)) {
        InterlockedIncrement(&s->refs);
        *out = s;
        return S_OK;
    }
    if (IsEqualGUID(riid, &kIID_IPersistFolder)) {
        InterlockedIncrement(&s->refs);
        *out = &s->lpPersistVtbl;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI mnsf_addref(MockNsFolder *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI mnsf_release(MockNsFolder *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI mnsf_stub(void *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI mnsf_enum(MockNsFolder *s, HWND hwnd, DWORD flags, void **ppenum)
{
    (void)hwnd; (void)flags;
    if (ppenum) *ppenum = NULL;
    if (s->protect_on_enum && s->page_to_protect) protect_noaccess(s->page_to_protect);
    return E_NOTIMPL;
}
static HRESULT WINAPI mnsf_gdn(MockNsFolder *s, const void *pidl, DWORD flags, STRRET_t *sr)
{
    (void)pidl; (void)flags;
    if (s->protect_on_gdn && s->page_to_protect) protect_noaccess(s->page_to_protect);
    const WCHAR *txt = s->gdn_text ? s->gdn_text : L"C:\\h16_test.txt";
    size_t len = wcslen(txt) + 1;
    WCHAR *dup = (WCHAR *)CoTaskMemAlloc(len * sizeof(WCHAR));
    if (!dup) return E_OUTOFMEMORY;
    memcpy(dup, txt, len * sizeof(WCHAR));
    sr->uType = 0 /* STRRET_WSTR */;
    sr->u.pOleStr = dup;
    return S_OK;
}
static HRESULT WINAPI mnsf_pf_qi(void *p, REFIID r, void **o) { return mnsf_qi(mnsf_from_pf(p), r, o); }
static ULONG WINAPI mnsf_pf_addref(void *p) { return mnsf_addref(mnsf_from_pf(p)); }
static ULONG WINAPI mnsf_pf_release(void *p) { return mnsf_release(mnsf_from_pf(p)); }
static HRESULT WINAPI mnsf_pf_clsid(void *p, CLSID *c) { (void)p; *c = kCLSID_TestNsExt; return S_OK; }
static HRESULT WINAPI mnsf_pf_init(void *p, const void *pidl) { (void)p; (void)pidl; return S_OK; }

static const void *kMockNsFolderVtbl[13] = {
    mnsf_qi, mnsf_addref, mnsf_release,
    mnsf_stub, mnsf_enum, mnsf_stub, mnsf_stub, mnsf_stub, mnsf_stub, mnsf_stub, mnsf_stub, mnsf_gdn, mnsf_stub
};
static const void *kMockNsPersistVtbl[5] = {
    mnsf_pf_qi, mnsf_pf_addref, mnsf_pf_release, mnsf_pf_clsid, mnsf_pf_init
};

typedef struct MockNsCF {
    const void *lpVtbl;
    volatile LONG refs;
    MockNsFolder *target;
} MockNsCF;
static HRESULT WINAPI mncf_qi(MockNsCF *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    *o = NULL;
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &IID_IClassFactory)) {
        InterlockedIncrement(&s->refs); *o = s; return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI mncf_addref(MockNsCF *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI mncf_release(MockNsCF *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI mncf_create(MockNsCF *s, IUnknown *outer, REFIID r, void **o)
{
    if (outer) return CLASS_E_NOAGGREGATION;
    return mnsf_qi(s->target, r, o);
}
static HRESULT WINAPI mncf_lock(MockNsCF *s, BOOL f) { (void)s; (void)f; return S_OK; }
static const void *kMockNsCFVtbl[5] = { mncf_qi, mncf_addref, mncf_release, mncf_create, mncf_lock };

typedef struct MockShellItem {
    const void *lpVtbl;
    volatile LONG refs;
    void *page_to_protect;
} MockShellItem;

static HRESULT WINAPI msi_qi(MockShellItem *s, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &kIID_IShellItem)) {
        InterlockedIncrement(&s->refs);
        *out = s;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI msi_addref(MockShellItem *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI msi_release(MockShellItem *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI msi_stub(void *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI msi_get_name(MockShellItem *s, DWORD sigdn, WCHAR **out)
{
    (void)sigdn;
    if (s->page_to_protect) protect_noaccess(s->page_to_protect);
    if (out) *out = NULL;
    return E_FAIL;
}
static const void *kMockShellItemVtbl[8] = {
    msi_qi, msi_addref, msi_release, msi_stub, msi_stub, msi_get_name, msi_stub, msi_stub
};

typedef struct MockPidlStream {
    const void *lpVtbl;
    volatile LONG refs;
    int read_call;
    void *page_to_protect;
} MockPidlStream;

static HRESULT WINAPI mps_qi(MockPidlStream *s, REFIID riid, void **out)
{
    (void)riid;
    if (!out) return E_POINTER;
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mps_addref(MockPidlStream *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI mps_release(MockPidlStream *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI mps_read(MockPidlStream *s, void *pv, ULONG cb, ULONG *pcbRead)
{
    s->read_call++;
    if (s->read_call == 1 && cb == 2) {
        USHORT len = 2;
        memcpy(pv, &len, 2);
        if (pcbRead) *pcbRead = 2;
        return S_OK;
    }
    if (s->read_call == 2 && cb == 2) {
        USHORT term = 0;
        memcpy(pv, &term, 2);
        if (pcbRead) *pcbRead = 2;
        if (s->page_to_protect) protect_noaccess(s->page_to_protect);
        return S_OK;
    }
    return E_FAIL;
}
static const void *kMockPidlStreamVtbl[4] = { mps_qi, mps_addref, mps_release, mps_read };

typedef struct MockBoundObj {
    const void *lpVtbl;
    volatile LONG refs;
} MockBoundObj;
static HRESULT WINAPI mbo_qi(MockBoundObj *s, REFIID r, void **o) { (void)s; (void)r; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI mbo_addref(MockBoundObj *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI mbo_release(MockBoundObj *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static const void *kMockBoundObjVtbl[] = { mbo_qi, mbo_addref, mbo_release };

typedef struct MockBindSF {
    const void *lpVtbl;
    volatile LONG refs;
    void *page_to_protect;
    MockBoundObj *bound;
} MockBindSF;
static HRESULT WINAPI mbsf_qi(MockBindSF *s, REFIID r, void **o) { (void)s; (void)r; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI mbsf_addref(MockBindSF *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI mbsf_release(MockBindSF *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI mbsf_stub(void *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI mbsf_bind(MockBindSF *s, const void *pidl, void *pbc, REFIID riid, void **ppv)
{
    (void)pidl; (void)pbc; (void)riid;
    InterlockedIncrement(&s->bound->refs);
    *ppv = s->bound;
    if (s->page_to_protect) protect_noaccess(s->page_to_protect);
    return S_OK;
}
static const void *kMockBindSFVtbl[6] = {
    mbsf_qi, mbsf_addref, mbsf_release, mbsf_stub, mbsf_stub, mbsf_bind
};

typedef struct MockPAI {
    const void *lpVtbl;
    volatile LONG refs;
    void *page_to_protect;
} MockPAI;
static HRESULT WINAPI mpai_qi(MockPAI *s, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualGUID(riid, &kIID_IParentAndItem)) {
        InterlockedIncrement(&s->refs);
        *out = s;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI mpai_addref(MockPAI *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI mpai_release(MockPAI *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI mpai_set(void *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI mpai_get(MockPAI *s, void **ppParent, void **ppsf, void **ppChild)
{
    if (ppsf) *ppsf = NULL;
    BYTE *par = (BYTE *)CoTaskMemAlloc(8);
    BYTE *ch = (BYTE *)CoTaskMemAlloc(8);
    if (!par || !ch) { CoTaskMemFree(par); CoTaskMemFree(ch); return E_OUTOFMEMORY; }
    memset(par, 0, 8); *(WORD *)par = 6; par[2] = 0x31; par[3] = 'a';
    memset(ch, 0, 8);  *(WORD *)ch = 6;  ch[2] = 0x32;  ch[3] = 'b';
    *ppParent = par;
    *ppChild = ch;
    if (s->page_to_protect) protect_noaccess(s->page_to_protect);
    return S_OK;
}
static const void *kMockPAIVtbl[5] = { mpai_qi, mpai_addref, mpai_release, mpai_set, mpai_get };

static void test_shell32_pidl_postio(HMODULE sh32)
{
    typedef HRESULT (WINAPI *pSHCreateItemFromIDList)(const void *, REFIID, void **);
    typedef HRESULT (WINAPI *pILLoadFromStreamEx)(void *, void **);
    typedef HRESULT (WINAPI *pSHBindToFolderIDListParent)(void *, const void *, REFIID, void **, const void **);
    typedef HRESULT (WINAPI *pSHGetIDListFromObject)(IUnknown *, void **);

    pSHCreateItemFromIDList fnCreateItem = (pSHCreateItemFromIDList)GetProcAddress(sh32, "SHCreateItemFromIDList");
    pILLoadFromStreamEx fnLoadStm = (pILLoadFromStreamEx)GetProcAddress(sh32, "ILLoadFromStreamEx");
    pSHBindToFolderIDListParent fnBindPar = (pSHBindToFolderIDListParent)GetProcAddress(sh32, "SHBindToFolderIDListParent");
    pSHGetIDListFromObject fnGetIdl = (pSHGetIDListFromObject)GetProcAddress(sh32, "SHGetIDListFromObject");

    CHECK(fnCreateItem && fnLoadStm && fnBindPar && fnGetIdl, "shell32_pidl exports");
    if (!fnCreateItem || !fnLoadStm || !fnBindPar || !fnGetIdl) return;

    /* 4a: TransferStub::Advise + ShellItem2::Compare */
    WORD empty_pidl = 0;
    IUnknown *item = NULL;
    HRESULT hr = fnCreateItem(&empty_pidl, &kIID_IShellItem, (void **)&item);
    CHECK(SUCCEEDED(hr) && item != NULL, "SHCreateItemFromIDList(desktop) hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && item) {
        typedef HRESULT (WINAPI *pBindToHandler)(void *, void *, REFGUID, REFIID, void **);
        typedef HRESULT (WINAPI *pCompare)(void *, void *, DWORD, int *);
        void **ivt = *(void ***)item;

        IUnknown *ts = NULL;
        hr = ((pBindToHandler)ivt[3])(item, NULL, &kBHID_Transfer, &kIID_ITransferSource, (void **)&ts);
        CHECK(SUCCEEDED(hr) && ts != NULL, "BindToHandler(BHID_Transfer) hr=0x%08lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && ts) {
            void *page = alloc_page();
            if (page) {
                typedef HRESULT (WINAPI *pAdvise)(void *, void *, DWORD *);
                void **tvt = *(void ***)ts;
                ProtectOnQIObj sink = { kProtectOnQIVtbl, 1, page, &kIID_ITransferAdviseSink };
                hr = ((pAdvise)tvt[3])(ts, &sink, (DWORD *)page);
                CHECK(hr == E_POINTER, "SIB-H16IO-22 TransferStub::Advise NOACCESS hr=0x%08lx", (unsigned long)hr);
                CHECK(sink.refs == 1, "SIB-H16IO-22 TransferStub::Advise leaked sink ref (refs=%ld, want 1)", (long)sink.refs);
                VirtualFree(page, 0, MEM_RELEASE);
            }
            IUnknown_Release(ts);
        }

        void *page = alloc_page();
        if (page) {
            MockShellItem other = { kMockShellItemVtbl, 1, page };
            hr = ((pCompare)ivt[7])(item, &other, 0, (int *)page);
            CHECK(hr == E_INVALIDARG, "SIB-H16IO-22 ShellItem2::Compare NOACCESS hr=0x%08lx", (unsigned long)hr);
            VirtualFree(page, 0, MEM_RELEASE);
        }
        IUnknown_Release(item);
    }

    /* 4b: ILLoadFromStreamEx */
    {
        void *page = alloc_page();
        if (page) {
            MockPidlStream stm = { kMockPidlStreamVtbl, 1, 0, page };
            hr = fnLoadStm(&stm, (void **)page);
            CHECK(hr == E_POINTER, "SIB-H16IO-22 ILLoadFromStreamEx NOACCESS hr=0x%08lx", (unsigned long)hr);
            CHECK(stm.refs == 1, "ILLoadFromStreamEx stm refs=%ld", (long)stm.refs);
            VirtualFree(page, 0, MEM_RELEASE);
        }
    }

    /* 4c: SHBindToFolderIDListParent */
    {
        void *page = alloc_page();
        if (page) {
            BYTE two_item[18];
            memset(two_item, 0, sizeof(two_item));
            *(WORD *)(two_item + 0) = 8; two_item[2] = 0x31; two_item[3] = 'a';
            *(WORD *)(two_item + 8) = 8; two_item[10] = 0x32; two_item[11] = 'b';
            MockBoundObj bound = { kMockBoundObjVtbl, 0 };
            MockBindSF sf = { kMockBindSFVtbl, 1, page, &bound };
            void *out_obj = NULL;
            hr = fnBindPar(&sf, two_item, &kIID_IShellFolder, &out_obj, (const void **)page);
            CHECK(hr == E_POINTER, "SIB-H16IO-22 SHBindToFolderIDListParent NOACCESS hr=0x%08lx", (unsigned long)hr);
            CHECK(out_obj == NULL && bound.refs == 0, "SIB-H16IO-22 SHBindToFolderIDListParent rollback out=%p refs=%ld",
                  out_obj, (long)bound.refs);
            VirtualFree(page, 0, MEM_RELEASE);
        }
    }

    /* 4d: SHGetIDListFromObject (IParentAndItem path) */
    {
        void *page = alloc_page();
        if (page) {
            MockPAI pai = { kMockPAIVtbl, 1, page };
            hr = fnGetIdl((IUnknown *)&pai, (void **)page);
            CHECK(hr == E_POINTER, "SIB-H16IO-22 SHGetIDListFromObject(IParentAndItem) NOACCESS hr=0x%08lx", (unsigned long)hr);
            CHECK(pai.refs == 1, "SHGetIDListFromObject pai refs=%ld", (long)pai.refs);
            VirtualFree(page, 0, MEM_RELEASE);
        }
    }

    /* 4e: SHGetDataFromIDListW (FINDDATA + DESCRIPTIONID) & SHGetDataFromIDListA post-AppCall NOACCESS */
    {
        typedef HRESULT (WINAPI *pSHGetDataFromIDList)(void *, const void *, int, void *, int);
        pSHGetDataFromIDList fnDataW = (pSHGetDataFromIDList)GetProcAddress(sh32, "SHGetDataFromIDListW");
        pSHGetDataFromIDList fnDataA = (pSHGetDataFromIDList)GetProcAddress(sh32, "SHGetDataFromIDListA");
        CHECK(fnDataW && fnDataA, "SHGetDataFromIDListW/A exports");
        if (fnDataW && fnDataA) {
            void *page = alloc_page();
            if (page) {
                BYTE item_pidl[10];
                memset(item_pidl, 0, sizeof(item_pidl));
                *(WORD *)item_pidl = 8; item_pidl[2] = 0x32; item_pidl[3] = 'x';
                MockNsFolder nsf = { kMockNsFolderVtbl, kMockNsPersistVtbl, 1, page, 0, 1, L"C:\\h16_test.txt" };
                hr = fnDataW(&nsf, item_pidl, 1 /* SHGDFIL_FINDDATA */, page, (int)sizeof(WIN32_FIND_DATAW));
                CHECK(hr == E_POINTER, "SHGetDataFromIDListW(FINDDATA) NOACCESS hr=0x%08lx", (unsigned long)hr);
                protect_rw(page);
                hr = fnDataW(&nsf, item_pidl, 3 /* SHGDFIL_DESCRIPTIONID */, page, 32);
                CHECK(hr == E_POINTER, "SHGetDataFromIDListW(DESCRIPTIONID) NOACCESS hr=0x%08lx", (unsigned long)hr);
                protect_rw(page);
                hr = fnDataA(&nsf, item_pidl, 1 /* SHGDFIL_FINDDATA */, page, (int)sizeof(WIN32_FIND_DATAA));
                CHECK(hr == E_POINTER, "SHGetDataFromIDListA(FINDDATA) NOACCESS hr=0x%08lx", (unsigned long)hr);
                VirtualFree(page, 0, MEM_RELEASE);
            }
        }
    }

    /* 4f: SHGetNameFromIDList (live shlwapi StrRetToStrW path) & BindToHandler(BHID_EnumItems) */
    {
        typedef HRESULT (WINAPI *pSHGetNameFromIDList)(const void *, DWORD, WCHAR **);
        pSHGetNameFromIDList fnGetName = (pSHGetNameFromIDList)GetProcAddress(sh32, "SHGetNameFromIDList");
        CHECK(fnGetName != NULL, "SHGetNameFromIDList export");
        void *page = alloc_page();
        if (fnGetName && page) {
            MockNsFolder nsf = { kMockNsFolderVtbl, kMockNsPersistVtbl, 1, page, 0, 1, L"TestNsChild" };
            MockNsCF cf = { kMockNsCFVtbl, 1, &nsf };
            DWORD reg_cookie = 0;
            HRESULT chr = CoRegisterClassObject(&kCLSID_TestNsExt, (IUnknown *)&cf,
                                                CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &reg_cookie);
            CHECK(SUCCEEDED(chr), "CoRegisterClassObject TestNsExt hr=0x%08lx", (unsigned long)chr);
            if (SUCCEEDED(chr)) {
                /* 2-item PIDL: [20B regitem {0x1f, 0x50, CLSID}] + [6B child] + [2B term] */
                BYTE ns_child[28];
                memset(ns_child, 0, sizeof(ns_child));
                *(WORD *)(ns_child + 0) = 20;
                ns_child[2] = 0x1f; ns_child[3] = 0x50;
                memcpy(ns_child + 4, &kCLSID_TestNsExt, 16);
                *(WORD *)(ns_child + 20) = 6;
                ns_child[22] = 0x32; ns_child[23] = 'c';
                hr = fnGetName(ns_child, 0 /* SIGDN_NORMALDISPLAY */, (WCHAR **)page);
                CHECK(hr == E_POINTER, "SIB-H16IO-22 SHGetNameFromIDList NOACCESS hr=0x%08lx", (unsigned long)hr);

                /* 1-item PIDL for BindToHandler(BHID_EnumItems) */
                protect_rw(page);
                BYTE ns_root[22];
                memset(ns_root, 0, sizeof(ns_root));
                *(WORD *)(ns_root + 0) = 20;
                ns_root[2] = 0x1f; ns_root[3] = 0x50;
                memcpy(ns_root + 4, &kCLSID_TestNsExt, 16);
                IUnknown *ns_item = NULL;
                hr = fnCreateItem(ns_root, &kIID_IShellItem, (void **)&ns_item);
                CHECK(SUCCEEDED(hr) && ns_item != NULL, "SHCreateItemFromIDList(ns_root) hr=0x%08lx", (unsigned long)hr);
                if (SUCCEEDED(hr) && ns_item) {
                    typedef HRESULT (WINAPI *pBindToHandler)(void *, void *, REFGUID, REFIID, void **);
                    void **ivt = *(void ***)ns_item;
                    nsf.protect_on_gdn = 0;
                    nsf.protect_on_enum = 1;
                    hr = ((pBindToHandler)ivt[3])(ns_item, NULL, &kBHID_EnumItems, &kIID_IEnumShellItems, (void **)page);
                    CHECK(hr == E_POINTER, "SIB-H16IO-22 BindToHandler(BHID_EnumItems) NOACCESS hr=0x%08lx", (unsigned long)hr);
                    IUnknown_Release(ns_item);
                }
                CoRevokeClassObject(reg_cookie);
            }
            VirtualFree(page, 0, MEM_RELEASE);
        }
    }
}

/* ============================================================================
 * 5. SIB-H16IO-27: dx8vb.cpp (d3d_buf_xfer & d3dx_mesh_xfer)
 * ============================================================================ */
typedef struct MockD3DBuf8 {
    const void *lpVtbl;
    volatile LONG refs;
    BYTE storage[64];
    void *page_to_protect;
    int unlock_count;
} MockD3DBuf8;

static HRESULT WINAPI mb8_qi(MockD3DBuf8 *s, REFIID r, void **o) { (void)s; (void)r; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI mb8_addref(MockD3DBuf8 *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI mb8_release(MockD3DBuf8 *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI mb8_stub(void *s) { (void)s; return S_OK; }
static HRESULT WINAPI mb8_lock(MockD3DBuf8 *s, UINT off, UINT sz, BYTE **ppb, DWORD flags)
{
    (void)off; (void)sz; (void)flags;
    *ppb = s->storage;
    if (s->page_to_protect) protect_noaccess(s->page_to_protect);
    return S_OK;
}
static HRESULT WINAPI mb8_unlock(MockD3DBuf8 *s)
{
    s->unlock_count++;
    return S_OK;
}
static const void *kMockD3DBuf8Vtbl[13] = {
    mb8_qi, mb8_addref, mb8_release,
    mb8_stub, mb8_stub, mb8_stub, mb8_stub, mb8_stub, mb8_stub, mb8_stub, mb8_stub,
    mb8_lock, mb8_unlock
};

typedef struct MockMesh8 {
    const void *lpVtbl;
    volatile LONG refs;
    BYTE vb[64];
    BYTE ib[64];
    void *page_to_protect;
    int vb_unlocks;
    int ib_unlocks;
} MockMesh8;

static HRESULT WINAPI mm8_qi(MockMesh8 *s, REFIID r, void **o) { (void)s; (void)r; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI mm8_addref(MockMesh8 *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI mm8_release(MockMesh8 *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI mm8_stub(void *s) { (void)s; return S_OK; }
static HRESULT WINAPI mm8_lock_vb(MockMesh8 *s, DWORD flags, BYTE **pp)
{
    (void)flags;
    *pp = s->vb;
    if (s->page_to_protect) protect_noaccess(s->page_to_protect);
    return S_OK;
}
static HRESULT WINAPI mm8_unlock_vb(MockMesh8 *s) { s->vb_unlocks++; return S_OK; }
static HRESULT WINAPI mm8_lock_ib(MockMesh8 *s, DWORD flags, BYTE **pp)
{
    (void)flags;
    *pp = s->ib;
    if (s->page_to_protect) protect_noaccess(s->page_to_protect);
    return S_OK;
}
static HRESULT WINAPI mm8_unlock_ib(MockMesh8 *s) { s->ib_unlocks++; return S_OK; }
static const void *kMockMesh8Vtbl[18] = {
    mm8_qi, mm8_addref, mm8_release,
    mm8_stub, mm8_stub, mm8_stub, mm8_stub, mm8_stub, mm8_stub, mm8_stub, mm8_stub, mm8_stub, mm8_stub, mm8_stub,
    mm8_lock_vb, mm8_unlock_vb, mm8_lock_ib, mm8_unlock_ib
};

static void test_dx8vb_postio(void)
{
    HMODULE dx8 = LoadLibraryA("dx8vb.dll");
    CHECK(dx8 != NULL, "load dx8vb.dll");
    if (!dx8) return;
    typedef HRESULT (WINAPI *pXfer)(void *, LONG, LONG, DWORD, void *);
    pXfer fnVbSet = (pXfer)GetProcAddress(dx8, "D3DVertexBuffer8SetData");
    pXfer fnVbGet = (pXfer)GetProcAddress(dx8, "D3DVertexBuffer8GetData");
    pXfer fnMeshVbSet = (pXfer)GetProcAddress(dx8, "D3DXMeshVertexBuffer8SetData");
    pXfer fnMeshIbGet = (pXfer)GetProcAddress(dx8, "D3DXMeshIndexBuffer8GetData");
    CHECK(fnVbSet && fnVbGet && fnMeshVbSet && fnMeshIbGet, "dx8vb xfer exports");
    if (!fnVbSet || !fnVbGet || !fnMeshVbSet || !fnMeshIbGet) return;

    void *page = alloc_page();
    CHECK(page != NULL, "alloc_page dx8vb");
    if (!page) return;
    memset(page, 0x5A, 16);

    /* Happy path */
    MockD3DBuf8 buf = { kMockD3DBuf8Vtbl, 1, { 0 }, NULL, 0 };
    HRESULT hr = fnVbSet(&buf, 0, 16, 0, page);
    CHECK(hr == S_OK && buf.storage[0] == 0x5A && buf.unlock_count == 1, "dx8vb VB SetData happy");

    /* Post-Lock NOACCESS on data: must return E_POINTER AND still call Unlock()! */
    buf.page_to_protect = page;
    buf.unlock_count = 0;
    hr = fnVbSet(&buf, 0, 16, 0, page);
    CHECK(hr == E_POINTER && buf.unlock_count == 1,
          "SIB-H16IO-27 D3DVertexBuffer8SetData NOACCESS hr=0x%08lx unlocks=%d", (unsigned long)hr, buf.unlock_count);

    protect_rw(page);
    buf.unlock_count = 0;
    hr = fnVbGet(&buf, 0, 16, 0, page);
    CHECK(hr == E_POINTER && buf.unlock_count == 1,
          "SIB-H16IO-27 D3DVertexBuffer8GetData NOACCESS hr=0x%08lx unlocks=%d", (unsigned long)hr, buf.unlock_count);

    /* Mesh VB SetData & IB GetData */
    protect_rw(page);
    MockMesh8 mesh = { kMockMesh8Vtbl, 1, { 0 }, { 0x3C }, page, 0, 0 };
    hr = fnMeshVbSet(&mesh, 4, 16, 0, page);
    CHECK(hr == E_POINTER && mesh.vb_unlocks == 1,
          "SIB-H16IO-27 D3DXMeshVertexBuffer8SetData NOACCESS hr=0x%08lx unlocks=%d", (unsigned long)hr, mesh.vb_unlocks);

    protect_rw(page);
    hr = fnMeshIbGet(&mesh, 0, 16, 0, page);
    CHECK(hr == E_POINTER && mesh.ib_unlocks == 1,
          "SIB-H16IO-27 D3DXMeshIndexBuffer8GetData NOACCESS hr=0x%08lx unlocks=%d", (unsigned long)hr, mesh.ib_unlocks);

    VirtualFree(page, 0, MEM_RELEASE);
}

/* ============================================================================
 * 6. SIB-H16IO-27: d3d10.cpp post-AppCall raw *out writes
 * ============================================================================ */
typedef struct MockD3D10Dev {
    const void *lpVtbl;
    volatile LONG refs;
    void *page_to_protect;
    int protect_on_addref;
    int protect_on_qi;
} MockD3D10Dev;

static HRESULT WINAPI md10_qi(MockD3D10Dev *s, REFIID riid, void **out)
{
    (void)riid;
    if (s->protect_on_qi && s->page_to_protect) protect_noaccess(s->page_to_protect);
    if (out) *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI md10_addref(MockD3D10Dev *s)
{
    ULONG r = (ULONG)InterlockedIncrement(&s->refs);
    if (s->protect_on_addref && s->page_to_protect) protect_noaccess(s->page_to_protect);
    return r;
}
static ULONG WINAPI md10_release(MockD3D10Dev *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static const void *kMockD3D10DevVtbl[] = { md10_qi, md10_addref, md10_release };

static void test_d3d10_postio(void)
{
    HMODULE d3d = LoadLibraryA("d3d10.dll");
    CHECK(d3d != NULL, "load d3d10.dll");
    if (!d3d) return;
    typedef HRESULT (WINAPI *pCreateSB)(void *, void *, void **);
    typedef HRESULT (WINAPI *pCreateFx)(void *, SIZE_T, UINT, void *, void *, void **);
    pCreateSB fnSB = (pCreateSB)GetProcAddress(d3d, "D3D10CreateStateBlock");
    pCreateFx fnFx = (pCreateFx)GetProcAddress(d3d, "D3D10CreateEffectFromMemory");
    CHECK(fnSB && fnFx, "d3d10 exports");
    if (!fnSB || !fnFx) return;

    BYTE mask[128] = { 0 };
    void *page = alloc_page();
    CHECK(page != NULL, "alloc_page d3d10");
    if (!page) return;

    /* 6a: D3D10CreateStateBlock post-AddRef NOACCESS on *out */
    MockD3D10Dev dev = { kMockD3D10DevVtbl, 1, page, 1, 0 };
    HRESULT hr = fnSB(&dev, mask, (void **)page);
    CHECK(hr == E_POINTER && dev.refs == 1,
          "SIB-H16IO-27 D3D10CreateStateBlock NOACCESS hr=0x%08lx refs=%ld", (unsigned long)hr, (long)dev.refs);

    /* 6b: StateBlock::GetDevice post-AddRef NOACCESS on *out */
    protect_rw(page);
    dev.protect_on_addref = 0;
    IUnknown *sb = NULL;
    hr = fnSB(&dev, mask, (void **)&sb);
    CHECK(SUCCEEDED(hr) && sb != NULL && dev.refs == 2, "D3D10CreateStateBlock happy hr=0x%08lx refs=%ld", (unsigned long)hr, (long)dev.refs);
    if (SUCCEEDED(hr) && sb) {
        typedef HRESULT (WINAPI *pGetDevice)(void *, void **);
        void **svt = *(void ***)sb;
        dev.protect_on_addref = 1;
        hr = ((pGetDevice)svt[6])(sb, (void **)page);
        CHECK(hr == E_POINTER && dev.refs == 2,
              "SIB-H16IO-27 StateBlock::GetDevice NOACCESS hr=0x%08lx refs=%ld", (unsigned long)hr, (long)dev.refs);
        dev.protect_on_addref = 0;
        IUnknown_Release(sb);
        CHECK(dev.refs == 1, "StateBlock release dev refs=%ld", (long)dev.refs);
    }

    /* 6c: D3D10CreateEffectFromMemory post-AppCall NOACCESS on *out */
    protect_rw(page);
    /* Minimal valid DXBC container with a 76-byte empty FX10 chunk */
    BYTE dxbc[32 + 4 + 8 + 76];
    memset(dxbc, 0, sizeof(dxbc));
    memcpy(dxbc, "DXBC", 4);
    *(DWORD *)(dxbc + 24) = (DWORD)sizeof(dxbc);
    *(DWORD *)(dxbc + 28) = 1;           /* chunk count */
    *(DWORD *)(dxbc + 32) = 36;          /* chunk 0 offset */
    memcpy(dxbc + 36, "FX10", 4);
    *(DWORD *)(dxbc + 40) = 76;          /* chunk 0 size */
    *(DWORD *)(dxbc + 44) = 0xfeff1001u; /* fx_4_0 magic */

    dev.protect_on_addref = 0;
    dev.protect_on_qi = 1;
    hr = fnFx(dxbc, sizeof(dxbc), 0, &dev, NULL, (void **)page);
    CHECK(hr == E_POINTER && dev.refs == 1,
          "SIB-H16IO-27 D3D10CreateEffectFromMemory NOACCESS hr=0x%08lx refs=%ld", (unsigned long)hr, (long)dev.refs);

    VirtualFree(page, 0, MEM_RELEASE);
}

/* ============================================================================
 * 7. H16O-14: amd_gpu.cpp AmdExtD3DCreateInterface post-AppCall raw *out (x64)
 * ============================================================================ */
#ifdef __x86_64__
static const GUID kIID_IAmdExtFfxApi = { 0xb58d6601, 0x7401, 0x4234, { 0x81,0x80,0x6f,0xeb,0xfc,0x0e,0x48,0x4c } };

static void test_amd_gpu_postio(void)
{
    HMODULE amd = LoadLibraryA("amdxc64.dll");
    CHECK(amd != NULL, "load amdxc64.dll");
    if (!amd) return;
    typedef HRESULT (__cdecl *pCreateIf)(IUnknown *, const GUID *, void **);
    pCreateIf fn = (pCreateIf)GetProcAddress(amd, "AmdExtD3DCreateInterface");
    CHECK(fn != NULL, "AmdExtD3DCreateInterface export");
    if (!fn) return;

    void *page = alloc_page();
    CHECK(page != NULL, "alloc_page amdxc64");
    if (!page) return;

    MockD3D10Dev outer = { kMockD3D10DevVtbl, 1, page, 0, 1 };
    HRESULT hr = fn((IUnknown *)&outer, &kIID_IAmdExtFfxApi, (void **)page);
    CHECK(hr == E_POINTER, "H16O-14 AmdExtD3DCreateInterface NOACCESS hr=0x%08lx", (unsigned long)hr);

    protect_rw(page);
    outer.protect_on_qi = 0;
    IUnknown *ffx = NULL;
    hr = fn((IUnknown *)&outer, &kIID_IAmdExtFfxApi, (void **)&ffx);
    CHECK(hr == S_OK && ffx != NULL, "AmdExtD3DCreateInterface happy hr=0x%08lx", (unsigned long)hr);
    if (ffx) IUnknown_Release(ffx);

    VirtualFree(page, 0, MEM_RELEASE);
}
#endif

/* ============================================================================
 * 8. H16O-13: amd_adl.cpp ADL2_Main_Control_Create & Display_* SEH unwind
 * ============================================================================ */
static int g_adl_throw = 0;
static void *__cdecl adl_test_alloc(int sz)
{
    if (g_adl_throw) RaiseException(H16_EXC, 0, 0, NULL);
    return malloc(sz > 0 ? (size_t)sz : 1);
}

typedef struct {
    void *ctx;
    int (__cdecl *fn_info)(void *, int, int *, void **, int);
    int (__cdecl *fn_map)(void *, int, int *, void **, int *, void **, int);
    int (__cdecl *fn_modes)(void *, int, int, int *, void **);
    int which;
} AdlSehArg;

static void call_adl_seh(void *p)
{
    AdlSehArg *a = (AdlSehArg *)p;
    int n1 = 0, n2 = 0;
    void *p1 = NULL, *p2 = NULL;
    if (a->which == 0) a->fn_info(a->ctx, -1, &n1, &p1, 0);
    else if (a->which == 1) a->fn_map(a->ctx, -1, &n1, &p1, &n2, &p2, 0);
    else a->fn_modes(a->ctx, -1, -1, &n1, &p1);
}

static void test_amd_adl(void)
{
#ifdef __x86_64__
    HMODULE adl = LoadLibraryA("atiadlxx.dll");
#else
    HMODULE adl = LoadLibraryA("atiadlxy.dll");
    if (!adl) adl = LoadLibraryA("atiadlxx.dll");
#endif
    CHECK(adl != NULL, "load atiadl");
    if (!adl) return;
    typedef int (__cdecl *pCreate)(void *(__cdecl *)(int), int, void **);
    typedef int (__cdecl *pDestroy)(void *);
    typedef int (__cdecl *pInfo)(void *, int, int *, void **, int);
    typedef int (__cdecl *pMap)(void *, int, int *, void **, int *, void **, int);
    typedef int (__cdecl *pModes)(void *, int, int, int *, void **);

    pCreate fnCreate = (pCreate)GetProcAddress(adl, "ADL2_Main_Control_Create");
    pDestroy fnDestroy = (pDestroy)GetProcAddress(adl, "ADL2_Main_Control_Destroy");
    pInfo fnInfo = (pInfo)GetProcAddress(adl, "ADL2_Display_DisplayInfo_Get");
    pMap fnMap = (pMap)GetProcAddress(adl, "ADL2_Display_DisplayMapConfig_Get");
    pModes fnModes = (pModes)GetProcAddress(adl, "ADL2_Display_Modes_Get");
    CHECK(fnCreate && fnDestroy && fnInfo && fnMap && fnModes, "ADL2 exports");
    if (!fnCreate || !fnDestroy || !fnInfo || !fnMap || !fnModes) return;

    void *ctx = NULL;
    int r = fnCreate(adl_test_alloc, 1, &ctx);
    CHECK(r == 0 && ctx != NULL, "ADL2_Main_Control_Create r=%d", r);
    if (r == 0 && ctx) {
        int n_info = 0, n_map = 0, n_tgt = 0, n_modes = 0;
        void *p1 = NULL, *p2 = NULL;
        CHECK(fnInfo(ctx, -1, &n_info, &p1, 0) == 0, "ADL2_Display_DisplayInfo_Get");
        free(p1); p1 = NULL;
        CHECK(fnMap(ctx, -1, &n_map, &p1, &n_tgt, &p2, 0) == 0, "ADL2_Display_DisplayMapConfig_Get");
        free(p1); free(p2); p1 = p2 = NULL;
        CHECK(fnModes(ctx, -1, -1, &n_modes, &p1) == 0, "ADL2_Display_Modes_Get");
        free(p1);
        CHECK(n_map == n_info && n_tgt == n_info && n_modes == n_info,
              "ADL2 display counts consistent info=%d map=%d tgt=%d modes=%d", n_info, n_map, n_tgt, n_modes);

        /* Exercise SEH unwind path across all 3 Display_* functions when AMD adapters with displays exist */
        g_adl_throw = 1;
        for (int w = 0; w < 3; w++) {
            AdlSehArg arg = { ctx, fnInfo, fnMap, fnModes, w };
            struct seh_node sn = { H16_EXC, 0 };
            int caught = seh_call(call_adl_seh, &arg, &sn);
            if (n_info > 0) {
                CHECK(caught == 1 && sn.code == H16_EXC,
                      "H16O-13 ADL2 Display SEH w=%d caught=%d code=0x%08lx", w, caught, (unsigned long)sn.code);
            } else {
                CHECK(caught == 0, "H16O-13 ADL2 Display w=%d no-adapter caught=%d", w, caught);
            }
        }
        g_adl_throw = 0;

        CHECK(fnDestroy(ctx) == 0, "ADL2_Main_Control_Destroy");
    }
}

/* ============================================================================
 * 9. H16O-15: gamingtcui.cpp TryCancelPendingGameUI SEH unwind & re-entrancy
 * ============================================================================ */
typedef void (WINAPI *GameUICb)(HRESULT, void *);
typedef HRESULT (WINAPI *pShowProfileCardUI)(void *, GameUICb, void *);
typedef HRESULT (WINAPI *pTryCancelPendingGameUI)(void);
typedef HRESULT (WINAPI *pProcessPendingGameUI)(BOOL);

static pShowProfileCardUI g_fn_show = NULL;
static pTryCancelPendingGameUI g_fn_cancel = NULL;
static int g_cancel_count = 0;
static int g_reent_done = 0;

static void WINAPI gaming_reent_cb(HRESULT hr, void *ctx)
{
    (void)ctx;
    if (hr == S_OK) g_reent_done++;
}
static void WINAPI gaming_cancel_cb(HRESULT hr, void *ctx)
{
    int idx = (int)(intptr_t)ctx;
    if (hr == (HRESULT)0x80004004u /* E_ABORT */) g_cancel_count++;
    if (idx == 0 && g_fn_show) g_fn_show(NULL, gaming_reent_cb, NULL);
}
static void WINAPI gaming_seh_cb(HRESULT hr, void *ctx)
{
    (void)hr;
    if ((int)(intptr_t)ctx == 0) RaiseException(H16_EXC, 0, 0, NULL);
}
static void call_gaming_cancel(void *p)
{
    (void)p;
    g_fn_cancel();
}

static void test_gamingtcui(void)
{
    HMODULE gm = LoadLibraryA("gamingtcui.dll");
    CHECK(gm != NULL, "load gamingtcui.dll");
    if (!gm) return;
    g_fn_show = (pShowProfileCardUI)GetProcAddress(gm, "ShowProfileCardUI");
    g_fn_cancel = (pTryCancelPendingGameUI)GetProcAddress(gm, "TryCancelPendingGameUI");
    pProcessPendingGameUI fnProc = (pProcessPendingGameUI)GetProcAddress(gm, "ProcessPendingGameUI");
    CHECK(g_fn_show && g_fn_cancel && fnProc, "gamingtcui exports");
    if (!g_fn_show || !g_fn_cancel || !fnProc) return;

    /* Normal cancel + re-entrant enqueue must not cancel newly queued item */
    g_cancel_count = 0;
    g_reent_done = 0;
    CHECK(g_fn_show(NULL, gaming_cancel_cb, (void *)0) == S_OK, "ShowProfileCardUI #0");
    CHECK(g_fn_show(NULL, gaming_cancel_cb, (void *)1) == S_OK, "ShowProfileCardUI #1");
    CHECK(g_fn_cancel() == S_OK, "TryCancelPendingGameUI");
    CHECK(g_cancel_count == 2 && g_reent_done == 0, "cancel=%d reent=%d", g_cancel_count, g_reent_done);
    CHECK(fnProc(FALSE) == S_OK && g_reent_done == 1, "re-enqueued drained=%d", g_reent_done);

    /* SEH unwind inside TryCancelPendingGameUI must free detached deque without leaking or wedging */
    for (int iter = 0; iter < 50; iter++) {
        for (int k = 0; k < 32; k++)
            g_fn_show(NULL, gaming_seh_cb, (void *)(intptr_t)k);
        struct seh_node sn = { H16_EXC, 0 };
        int caught = seh_call(call_gaming_cancel, NULL, &sn);
        if (caught != 1 || sn.code != H16_EXC) {
            CHECK(0, "H16O-15 gamingtcui SEH iter=%d caught=%d", iter, caught);
            break;
        }
    }
    /* Queue must be cleanly empty after unwind */
    g_cancel_count = 0;
    CHECK(g_fn_cancel() == S_OK && g_cancel_count == 0, "H16O-15 queue empty after SEH unwind");
}

int main(int argc, char **argv)
{
    if (argc > 1 && strcmp(argv[1], "--agile-exit") == 0)
        return run_agile_exit_child();

    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    HMODULE sh32 = LoadLibraryA("shell32.dll");
    CHECK(sh32 != NULL, "load shell32.dll");
    if (sh32) {
        test_shell32_ui_combox_seh(sh32);
        test_shell_ext_agile_exit();
        test_shell_ext_postio(sh32);
        test_shell32_pidl_postio(sh32);
    }
    test_dx8vb_postio();
    test_d3d10_postio();
#ifdef __x86_64__
    test_amd_gpu_postio();
#endif
    test_amd_adl();
    test_gamingtcui();
    CoUninitialize();

    printf("test_h16_sib_shl_1440: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) printf("TEST_H16_SIB_SHL_1440 OK\n");
    return g_fail ? 1 : 0;
}
