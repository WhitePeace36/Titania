/*
 * Bug Hunt 23 Systemic Class 1 + Class 4 regression test (test_h23_sys_c1_1440), dual-arch:
 *   Class 1 (P0 stack-pointer UnwindUndo -> heap-boxed + same-file SEH leaks):
 *     1. p2_inst_ext.cpp  WIMCopyFile SEH unwind closes FDs & unlinks partial dest; WIMEnumImageFiles
 *                         __builtin_longjmp + stack clobber + drain does not UAF stack ctx / leak entries.
 *     2. user32_events.cpp WM_PRINT (PrintDcGuard x3 + kids) __builtin_longjmp + stack clobber restores DC.
 *     3. usrmarshal.cpp   LPSAFEARRAY_UserSize/Marshal/Unmarshal & VARIANT_UserUnmarshal (VT_RECORD / BYREF)
 *                         happy paths + __builtin_longjmp + stack clobber drains ri/brg/vrg without stack UAF.
 *     4. dcomp.cpp        CreateEffectDescription + CompileEffectDescription happy path.
 *     5. imm.cpp          ImmPutImeMenuItemsIntoMappedFile happy path.
 *   Class 4 (P0/P1 raw guest callback / COM calls wrapped in tt::AppCall):
 *     6. loader_api.cpp   EnumResourceTypesW/A & EnumResourceNamesW/A happy path + nested Win32 + SEH catch.
 *     7. user32_display.cpp TIMERPROC firing with nested Win32 call; user32_xlate.cpp dual_dispatch(NULL).
 *     8. marshal.cpp      IExternalConnection (extconn_call_thunk) + cross-STA IClassFactory + IMessageFilter
 *                         (HandleInComingCall / RetryRejectedCall / LockServer).
 */
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); g_fails++; } \
} while (0)

#define EXC_CODE 0xE0002301u
static void raise_it(void) { RaiseException(EXC_CODE, 0, 0, NULL); }

/* ---- Dual-arch SEH helper ---- */
struct seh_node { volatile LONG asked; volatile DWORD code; };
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

static int unwinds(void (*fn)(void *), void *arg)
{
    struct seh_node sn = { 0, 0 };
    int caught = seh_call(fn, arg, &sn);
    return caught == 1 && sn.code == EXC_CODE;
}

/* Overwrite deep stack memory with 0xCC to catch any stack-pointer UnwindUndo UAF on subsequent drain. */
static __attribute__((noinline)) void clobber_stack(void)
{
    volatile unsigned char poison[8192];
    for (size_t i = 0; i < sizeof(poison); i++) poison[i] = 0xCCu;
    (void)poison[0];
}

static void drain_unwinds(void)
{
    /* GetThreadDpiAwarenessContext calls tt_undo_left() on the current thread. */
    typedef HANDLE (WINAPI *gtda_t)(void);
    HMODULE hu = GetModuleHandleW(L"user32.dll");
    if (!hu) hu = LoadLibraryW(L"user32.dll");
    gtda_t p = hu ? (gtda_t)GetProcAddress(hu, "GetThreadDpiAwarenessContext") : NULL;
    if (p) (void)p();
}

static BOOL write_file_w(const WCHAR *path, const void *data, DWORD len)
{
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return FALSE;
    DWORD wr = 0;
    BOOL ok = WriteFile(h, data, len, &wr, NULL) && wr == len;
    CloseHandle(h);
    return ok;
}

/* ================================================================== 1. WIMCopyFile + WIMEnumImageFiles */
typedef struct {
    DWORD    dwFileAttributes;
    FILETIME ftCreationTime, ftLastAccessTime, ftLastWriteTime;
    DWORD    nFileSizeHigh, nFileSizeLow, dwReserved0, dwReserved1;
    WCHAR    cFileName[MAX_PATH];
    WCHAR    cAlternateFileName[14];
    BYTE     bHash[20];
    void    *pSecurityDescriptor;
    WCHAR  **ppszAlternateStreamNames;
    BYTE    *pbReparseData;
    DWORD    cbReparseData;
    uint64_t uliResourceSize;
} TEST_WIM_FIND_DATA;

typedef BOOL (WINAPI *wim_copy_t)(const WCHAR *, const WCHAR *, void *, void *, BOOL *, DWORD);
typedef BOOL (WINAPI *wim_enum_t)(HANDLE, void *, void *, void *);

struct wim_copy_arg {
    wim_copy_t fn;
    const WCHAR *src;
    const WCHAR *dst;
    void *cb;
};

static DWORD WINAPI wim_copy_ok_cb(int64_t tot, int64_t done, int64_t stot, int64_t sdone,
                                   DWORD sn, DWORD reason, HANDLE sf, HANDLE df, void *ud)
{
    (void)tot; (void)done; (void)stot; (void)sdone; (void)sn; (void)reason; (void)sf; (void)df;
    if (ud) (*(int *)ud)++;
    return 0; /* PROGRESS_CONTINUE */
}

static DWORD WINAPI wim_copy_raise_cb(int64_t tot, int64_t done, int64_t stot, int64_t sdone,
                                      DWORD sn, DWORD reason, HANDLE sf, HANDLE df, void *ud)
{
    (void)tot; (void)done; (void)stot; (void)sdone; (void)sn; (void)reason; (void)sf; (void)df; (void)ud;
    raise_it();
    return 0;
}

static void wim_copy_call(void *p)
{
    struct wim_copy_arg *a = (struct wim_copy_arg *)p;
    a->fn(a->src, a->dst, a->cb, NULL, NULL, 0);
}

static void *g_wim_blj[5];
static void *volatile g_wim_stale_ef = NULL;
static int g_wim_enum_seen = 0;

static HRESULT WINAPI wim_enum_ok_cb(TEST_WIM_FIND_DATA *fd, void *ef, void *ud)
{
    (void)fd; (void)ef; (void)ud;
    g_wim_enum_seen++;
    return S_OK;
}

static HRESULT WINAPI wim_enum_blj_cb(TEST_WIM_FIND_DATA *fd, void *ef, void *ud)
{
    (void)fd; (void)ud;
    g_wim_stale_ef = ef;
    __builtin_longjmp(g_wim_blj, 1);
    return S_OK;
}

static HRESULT WINAPI wim_enum_raise_cb(TEST_WIM_FIND_DATA *fd, void *ef, void *ud)
{
    (void)fd; (void)ef; (void)ud;
    raise_it();
    return S_OK;
}

struct wim_enum_arg { wim_enum_t fn; HANDLE img; void *cb; };
static void wim_enum_call(void *p)
{
    struct wim_enum_arg *a = (struct wim_enum_arg *)p;
    a->fn(a->img, NULL, a->cb, NULL);
}

static __attribute__((noinline)) void run_wim_enum_blj(wim_enum_t pEnum, HANDLE himg)
{
    pEnum(himg, NULL, (void *)wim_enum_blj_cb, NULL);
}

static void test_wimgapi(void)
{
    HMODULE hw = LoadLibraryA("wimgapi.dll");
    CHECK(hw != NULL, "LoadLibrary(wimgapi.dll)");
    if (!hw) return;

    wim_copy_t pCopy = (wim_copy_t)GetProcAddress(hw, "WIMCopyFile");
    wim_enum_t pEnum = (wim_enum_t)GetProcAddress(hw, "WIMEnumImageFiles");
    typedef HANDLE (WINAPI *cf_t)(const WCHAR *, DWORD, DWORD, DWORD, DWORD, DWORD *);
    typedef BOOL   (WINAPI *ch_t)(HANDLE);
    typedef BOOL   (WINAPI *stp_t)(HANDLE, const WCHAR *);
    typedef HANDLE (WINAPI *cap_t)(HANDLE, const WCHAR *, DWORD);
    cf_t  pCreate = (cf_t)GetProcAddress(hw, "WIMCreateFile");
    ch_t  pClose  = (ch_t)GetProcAddress(hw, "WIMCloseHandle");
    stp_t pTmp    = (stp_t)GetProcAddress(hw, "WIMSetTemporaryPath");
    cap_t pCap    = (cap_t)GetProcAddress(hw, "WIMCaptureImage");
    CHECK(pCopy && pEnum && pCreate && pClose && pTmp && pCap, "wimgapi exports");
    if (!pCopy || !pEnum || !pCreate || !pClose || !pTmp || !pCap) return;

    WCHAR tmp[MAX_PATH], dir[MAX_PATH], src[MAX_PATH], dst[MAX_PATH], capdir[MAX_PATH], wimf[MAX_PATH], f1[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    swprintf(dir, MAX_PATH, L"%sh23c1_%lu", tmp, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(dir, NULL);
    swprintf(src, MAX_PATH, L"%s\\src.bin", dir);
    swprintf(dst, MAX_PATH, L"%s\\dst.bin", dir);

    char payload[4096];
    for (size_t i = 0; i < sizeof(payload); i++) payload[i] = (char)(i * 13 + 7);
    CHECK(write_file_w(src, payload, sizeof(payload)), "write WIMCopyFile src");

    /* Happy path */
    int cb_hits = 0;
    CHECK(pCopy(src, dst, (void *)wim_copy_ok_cb, &cb_hits, NULL, 0) && cb_hits >= 1,
          "WIMCopyFile happy path");
    DeleteFileW(dst);

    /* SEH unwind path: repeat 24x, verify partial dst is unlinked and no FD leak */
    for (int i = 0; i < 24; i++) {
        struct wim_copy_arg a = { pCopy, src, dst, (void *)wim_copy_raise_cb };
        CHECK(unwinds(wim_copy_call, &a), "WIMCopyFile SEH unwind iter %d", i);
        CHECK(GetFileAttributesW(dst) == INVALID_FILE_ATTRIBUTES, "WIMCopyFile partial dst unlinked iter %d", i);
    }

    /* WIMEnumImageFiles: capture small dir -> happy + __builtin_longjmp + stack clobber + SEH */
    swprintf(capdir, MAX_PATH, L"%s\\cap", dir);
    swprintf(wimf, MAX_PATH, L"%s\\test.wim", dir);
    swprintf(f1, MAX_PATH, L"%s\\alpha.txt", capdir);
    CreateDirectoryW(capdir, NULL);
    CHECK(write_file_w(f1, "hello wim", 9), "write cap file");

    DWORD cr = 0;
    HANDLE hwim = pCreate(wimf, GENERIC_WRITE | GENERIC_READ, 2 /* WIM_CREATE_ALWAYS */, 0, 0, &cr);
    CHECK(hwim != NULL, "WIMCreateFile");
    if (hwim) {
        pTmp(hwim, dir);
        HANDLE himg = pCap(hwim, capdir, 0);
        CHECK(himg != NULL, "WIMCaptureImage");
        if (himg) {
            g_wim_enum_seen = 0;
            CHECK(pEnum(himg, NULL, (void *)wim_enum_ok_cb, NULL) && g_wim_enum_seen >= 1,
                  "WIMEnumImageFiles happy path");

            g_wim_stale_ef = NULL;
            if (__builtin_setjmp(g_wim_blj) == 0) {
                run_wim_enum_blj(pEnum, himg);
            }
            CHECK(g_wim_stale_ef != NULL, "WIMEnumImageFiles blj captured ef");
            clobber_stack();
            /* Next WIMEnumImageFiles drains jumped-out state_undo on heap without touching dead stack */
            SetLastError(0);
            BOOL stale_ok = pEnum(himg, g_wim_stale_ef, (void *)wim_enum_ok_cb, NULL);
            CHECK(!stale_ok && GetLastError() == ERROR_INVALID_PARAMETER,
                  "WIMEnumImageFiles stale ef rejected cleanly after blj+clobber (ok=%d le=%lu)",
                  (int)stale_ok, (unsigned long)GetLastError());

            struct wim_enum_arg ea = { pEnum, himg, (void *)wim_enum_raise_cb };
            CHECK(unwinds(wim_enum_call, &ea), "WIMEnumImageFiles SEH unwind");
            pClose(himg);
        }
        pClose(hwim);
    }

    DeleteFileW(f1);
    RemoveDirectoryW(capdir);
    DeleteFileW(wimf);
    DeleteFileW(src);
    DeleteFileW(dst);
    RemoveDirectoryW(dir);
}

/* ================================================================== 2. user32_events WM_PRINT */
static void *g_print_blj[5];
static int g_print_child_hits = 0;
static int g_print_do_blj = 0;

static LRESULT CALLBACK print_child_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_PRINT) {
        g_print_child_hits++;
        if (g_print_do_blj) {
            g_print_do_blj = 0;
            __builtin_longjmp(g_print_blj, 1);
        }
        return 1;
    }
    return DefWindowProcW(h, m, wp, lp);
}

static __attribute__((noinline)) void run_wm_print(HWND parent, HDC mdc)
{
    SendMessageW(parent, WM_PRINT, (WPARAM)mdc,
                 PRF_NONCLIENT | PRF_CLIENT | PRF_ERASEBKGND | PRF_CHILDREN);
}

static void test_user32_print(void)
{
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H23C1PrintParent";
    RegisterClassW(&wc);

    WNDCLASSW wc2 = { 0 };
    wc2.lpfnWndProc = print_child_proc;
    wc2.hInstance = GetModuleHandleW(NULL);
    wc2.lpszClassName = L"H23C1PrintChild";
    RegisterClassW(&wc2);

    HWND parent = CreateWindowExW(0, L"H23C1PrintParent", L"P",
                                  WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                                  10, 10, 200, 160, NULL, NULL, wc.hInstance, NULL);
    CHECK(parent != NULL, "CreateWindowW parent");
    if (!parent) return;
    HWND child = CreateWindowExW(0, L"H23C1PrintChild", L"C",
                                 WS_CHILD | WS_VISIBLE,
                                 12, 14, 60, 40, parent, NULL, wc.hInstance, NULL);
    CHECK(child != NULL, "CreateWindowW child");

    HDC mdc = CreateCompatibleDC(NULL);
    HBITMAP bmp = CreateCompatibleBitmap(mdc, 200, 160);
    HGDIOBJ oldb = SelectObject(mdc, bmp);

    /* Happy path */
    g_print_child_hits = 0;
    g_print_do_blj = 0;
    run_wm_print(parent, mdc);
    POINT org = { 99, 99 };
    GetViewportOrgEx(mdc, &org);
    CHECK(g_print_child_hits == 1 && org.x == 0 && org.y == 0,
          "WM_PRINT happy path (hits=%d org=%ld,%ld)", g_print_child_hits, (long)org.x, (long)org.y);

    /* __builtin_longjmp out of child WM_PRINT + stack clobber + drain -> PrintDcGuard restores DC from heap */
    g_print_do_blj = 1;
    if (__builtin_setjmp(g_print_blj) == 0) {
        run_wm_print(parent, mdc);
    }
    clobber_stack();
    drain_unwinds();
    org.x = 99; org.y = 99;
    GetViewportOrgEx(mdc, &org);
    CHECK(g_print_child_hits == 2 && org.x == 0 && org.y == 0,
          "WM_PRINT blj+clobber restored DC (hits=%d org=%ld,%ld)", g_print_child_hits, (long)org.x, (long)org.y);

    SelectObject(mdc, oldb);
    DeleteObject(bmp);
    DeleteDC(mdc);
    DestroyWindow(parent);
}

/* ================================================================== 3. usrmarshal VT_RECORD / SAFEARRAY */
static const GUID TEST_REC_GUID = { 0x12345678, 0x2345, 0x4567, { 0x89,0xab,0xcd,0xef,0x01,0x23,0x45,0x67 } };

typedef struct {
    IRecordInfo iface;
    volatile LONG refs;
    volatile LONG init_cnt;
    volatile LONG clear_cnt;
    int blj_on_getsize;
    int blj_on_init;
    void *blj_buf[5];
} TestRecInfo;

static HRESULT WINAPI tri_qi(IRecordInfo *p, REFIID iid, void **out)
{
    TestRecInfo *s = (TestRecInfo *)p;
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IRecordInfo)) {
        InterlockedIncrement(&s->refs);
        *out = p;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI tri_addref(IRecordInfo *p) { return (ULONG)InterlockedIncrement(&((TestRecInfo *)p)->refs); }
static ULONG WINAPI tri_release(IRecordInfo *p) { return (ULONG)InterlockedDecrement(&((TestRecInfo *)p)->refs); }
static HRESULT WINAPI tri_init(IRecordInfo *p, PVOID pvNew)
{
    TestRecInfo *s = (TestRecInfo *)p;
    InterlockedIncrement(&s->init_cnt);
    if (pvNew) memset(pvNew, 0, 16);
    if (s->blj_on_init) { s->blj_on_init = 0; __builtin_longjmp(s->blj_buf, 1); }
    return S_OK;
}
static HRESULT WINAPI tri_clear(IRecordInfo *p, PVOID pvExisting)
{
    TestRecInfo *s = (TestRecInfo *)p;
    InterlockedIncrement(&s->clear_cnt);
    if (pvExisting) memset(pvExisting, 0, 16);
    return S_OK;
}
static HRESULT WINAPI tri_copy(IRecordInfo *p, PVOID src, PVOID dst) { (void)p; memcpy(dst, src, 16); return S_OK; }
static HRESULT WINAPI tri_getguid(IRecordInfo *p, GUID *g) { (void)p; *g = TEST_REC_GUID; return S_OK; }
static HRESULT WINAPI tri_getname(IRecordInfo *p, BSTR *n) { (void)p; *n = SysAllocString(L"TestRec"); return S_OK; }
static HRESULT WINAPI tri_getsize(IRecordInfo *p, ULONG *cb)
{
    TestRecInfo *s = (TestRecInfo *)p;
    if (s->blj_on_getsize) { s->blj_on_getsize = 0; __builtin_longjmp(s->blj_buf, 1); }
    *cb = 16;
    return S_OK;
}
static HRESULT WINAPI tri_gettypeinfo(IRecordInfo *p, ITypeInfo **ti) { (void)p; *ti = NULL; return E_NOTIMPL; }
static HRESULT WINAPI tri_getfield(IRecordInfo *p, PVOID pv, LPCOLESTR name, VARIANT *v) { (void)p; (void)pv; (void)name; (void)v; return E_NOTIMPL; }
static HRESULT WINAPI tri_getfieldnc(IRecordInfo *p, PVOID pv, LPCOLESTR name, VARIANT *v, PVOID *a) { (void)p; (void)pv; (void)name; (void)v; (void)a; return E_NOTIMPL; }
static HRESULT WINAPI tri_putfield(IRecordInfo *p, ULONG f, PVOID pv, LPCOLESTR name, VARIANT *v) { (void)p; (void)f; (void)pv; (void)name; (void)v; return E_NOTIMPL; }
static HRESULT WINAPI tri_putfieldnc(IRecordInfo *p, ULONG f, PVOID pv, LPCOLESTR name, VARIANT *v) { (void)p; (void)f; (void)pv; (void)name; (void)v; return E_NOTIMPL; }
static HRESULT WINAPI tri_getfnames(IRecordInfo *p, ULONG *c, BSTR *rg) { (void)p; (void)rg; *c = 0; return S_OK; }
static BOOL WINAPI tri_matching(IRecordInfo *p, IRecordInfo *o) { return p == o; }
static PVOID WINAPI tri_create(IRecordInfo *p) { (void)p; return CoTaskMemAlloc(16); }
static HRESULT WINAPI tri_createcopy(IRecordInfo *p, PVOID src, PVOID *dst) { (void)p; *dst = CoTaskMemAlloc(16); memcpy(*dst, src, 16); return S_OK; }
static HRESULT WINAPI tri_destroy(IRecordInfo *p, PVOID pv) { (void)p; CoTaskMemFree(pv); return S_OK; }

static IRecordInfoVtbl g_tri_vtbl = {
    tri_qi, tri_addref, tri_release,
    tri_init, tri_clear, tri_copy, tri_getguid, tri_getname, tri_getsize, tri_gettypeinfo,
    tri_getfield, tri_getfieldnc, tri_putfield, tri_putfieldnc, tri_getfnames,
    tri_matching, tri_create, tri_createcopy, tri_destroy
};

typedef ULONG (WINAPI *sa_usize_t)(ULONG *, ULONG, SAFEARRAY **);
typedef unsigned char *(WINAPI *sa_umar_t)(ULONG *, unsigned char *, SAFEARRAY **);
typedef unsigned char *(WINAPI *sa_uunmar_t)(ULONG *, unsigned char *, SAFEARRAY **);
typedef ULONG (WINAPI *var_usize_t)(ULONG *, ULONG, VARIANT *);
typedef unsigned char *(WINAPI *var_umar_t)(ULONG *, unsigned char *, VARIANT *);
typedef unsigned char *(WINAPI *var_uunmar_t)(ULONG *, unsigned char *, VARIANT *);
typedef void (WINAPI *var_ufree_t)(ULONG *, VARIANT *);

static __attribute__((noinline)) void run_sa_size(sa_usize_t fn, ULONG *fl, SAFEARRAY **psa)
{
    (void)fn(fl, 0, psa);
}
static __attribute__((noinline)) void run_sa_unmar(sa_uunmar_t fn, ULONG *fl, unsigned char *buf, SAFEARRAY **psa)
{
    (void)fn(fl, buf, psa);
}
static __attribute__((noinline)) void run_var_unmar(var_uunmar_t fn, ULONG *fl, unsigned char *buf, VARIANT *v)
{
    (void)fn(fl, buf, v);
}

static void test_usrmarshal(void)
{
    HMODULE hoa = LoadLibraryA("oleaut32.dll");
    CHECK(hoa != NULL, "LoadLibrary(oleaut32.dll)");
    if (!hoa) return;

    sa_usize_t   pSaSize   = (sa_usize_t)GetProcAddress(hoa, "LPSAFEARRAY_UserSize");
    sa_umar_t    pSaMar    = (sa_umar_t)GetProcAddress(hoa, "LPSAFEARRAY_UserMarshal");
    sa_uunmar_t  pSaUnmar  = (sa_uunmar_t)GetProcAddress(hoa, "LPSAFEARRAY_UserUnmarshal");
    var_usize_t  pVarSize  = (var_usize_t)GetProcAddress(hoa, "VARIANT_UserSize");
    var_umar_t   pVarMar   = (var_umar_t)GetProcAddress(hoa, "VARIANT_UserMarshal");
    var_uunmar_t pVarUnmar = (var_uunmar_t)GetProcAddress(hoa, "VARIANT_UserUnmarshal");
    var_ufree_t  pVarFree  = (var_ufree_t)GetProcAddress(hoa, "VARIANT_UserFree");
    CHECK(pSaSize && pSaMar && pSaUnmar && pVarSize && pVarMar && pVarUnmar && pVarFree, "usrmarshal exports");
    if (!pSaSize || !pSaMar || !pSaUnmar || !pVarSize || !pVarMar || !pVarUnmar || !pVarFree) return;

    TestRecInfo ri;
    memset(&ri, 0, sizeof(ri));
    ri.iface.lpVtbl = &g_tri_vtbl;
    ri.refs = 1;

    /* 3a. SAFEARRAY of VT_RECORD: happy round-trip + blj in UserSize & UserUnmarshal */
    SAFEARRAYBOUND sb = { 1, 0 };
    SAFEARRAY *sa = SafeArrayCreateEx(VT_RECORD, 1, &sb, &ri.iface);
    CHECK(sa != NULL, "SafeArrayCreateEx(VT_RECORD)");
    if (sa) {
        ULONG flags = MSHCTX_INPROC;
        ULONG sz = pSaSize(&flags, 0, &sa);
        CHECK(sz > 0 && sz < 8192, "LPSAFEARRAY_UserSize(VT_RECORD) sz=%lu", (unsigned long)sz);
        unsigned char *wire = (unsigned char *)calloc(1, sz + 256);
        unsigned char *end = pSaMar(&flags, wire, &sa);
        CHECK(end > wire && (ULONG)(end - wire) <= sz + 64, "LPSAFEARRAY_UserMarshal(VT_RECORD)");

        SAFEARRAY *sa2 = NULL;
        unsigned char *uend = pSaUnmar(&flags, wire, &sa2);
        CHECK(uend == end && sa2 != NULL, "LPSAFEARRAY_UserUnmarshal(VT_RECORD) happy");
        if (sa2) SafeArrayDestroy(sa2);

        /* Class 1 P0 test: blj inside GetSize during LPSAFEARRAY_UserSize */
        LONG refs_before = ri.refs;
        ri.blj_on_getsize = 1;
        if (__builtin_setjmp(ri.blj_buf) == 0) {
            run_sa_size(pSaSize, &flags, &sa);
        }
        clobber_stack();
        drain_unwinds();
        CHECK(ri.refs == refs_before, "LPSAFEARRAY_UserSize blj+clobber released ri (%ld vs %ld)",
              (long)ri.refs, (long)refs_before);

        /* Class 1 P0 test: blj inside GetSize during LPSAFEARRAY_UserUnmarshal (fresh marshal buffer!) */
        refs_before = ri.refs;
        end = pSaMar(&flags, wire, &sa);
        CHECK(end > wire, "LPSAFEARRAY_UserMarshal(VT_RECORD) #2");
        SAFEARRAY *sa3 = NULL;
        ri.blj_on_getsize = 1;
        if (__builtin_setjmp(ri.blj_buf) == 0) {
            run_sa_unmar(pSaUnmar, &flags, wire, &sa3);
        }
        clobber_stack();
        drain_unwinds();
        CHECK(ri.refs == refs_before, "LPSAFEARRAY_UserUnmarshal blj+clobber released ri (%ld vs %ld)",
              (long)ri.refs, (long)refs_before);

        free(wire);
        SafeArrayDestroy(sa);
    }

    /* 3b. VARIANT VT_RECORD & VT_RECORD|VT_BYREF: happy + blj in RecordInit */
    {
        ULONG flags = MSHCTX_INPROC;
        unsigned char rec_data[16];
        memset(rec_data, 0x5Au, sizeof(rec_data));
        VARIANT vsrc;
        VariantInit(&vsrc);
        vsrc.vt = VT_RECORD;
        vsrc.pvRecord = rec_data;
        vsrc.pRecInfo = &ri.iface;

        ULONG vsz = pVarSize(&flags, 0, &vsrc);
        CHECK(vsz > 0 && vsz < 8192, "VARIANT_UserSize(VT_RECORD) sz=%lu", (unsigned long)vsz);
        unsigned char *vwire = (unsigned char *)calloc(1, vsz + 256);
        unsigned char *vend = pVarMar(&flags, vwire, &vsrc);
        CHECK(vend > vwire, "VARIANT_UserMarshal(VT_RECORD)");

        VARIANT vdst;
        VariantInit(&vdst);
        unsigned char *vuend = pVarUnmar(&flags, vwire, &vdst);
        CHECK(vuend == vend && vdst.vt == VT_RECORD && vdst.pvRecord != NULL,
              "VARIANT_UserUnmarshal(VT_RECORD) happy");
        pVarFree(&flags, &vdst);

        /* Class 1 P0 test: blj inside RecordInit during VARIANT_UserUnmarshal (ValRecGuard, fresh marshal buffer!) */
        vend = pVarMar(&flags, vwire, &vsrc);
        CHECK(vend > vwire, "VARIANT_UserMarshal(VT_RECORD) #2");
        VARIANT vdst2;
        VariantInit(&vdst2);
        LONG clear_before = ri.clear_cnt;
        ri.blj_on_init = 1;
        if (__builtin_setjmp(ri.blj_buf) == 0) {
            run_var_unmar(pVarUnmar, &flags, vwire, &vdst2);
        }
        clobber_stack();
        drain_unwinds();
        CHECK(ri.clear_cnt > clear_before, "VARIANT_UserUnmarshal(ValRecGuard) blj+clobber ran RecordClear");
        free(vwire);

        /* VT_RECORD | VT_BYREF happy round-trip */
        VARIANT vbsrc;
        VariantInit(&vbsrc);
        vbsrc.vt = VT_RECORD | VT_BYREF;
        vbsrc.pvRecord = rec_data;
        vbsrc.pRecInfo = &ri.iface;
        ULONG bsz = pVarSize(&flags, 0, &vbsrc);
        unsigned char *bwire = (unsigned char *)calloc(1, bsz + 256);
        unsigned char *bend = pVarMar(&flags, bwire, &vbsrc);
        VARIANT vbdst;
        VariantInit(&vbdst);
        unsigned char *buend = pVarUnmar(&flags, bwire, &vbdst);
        CHECK(buend == bend && vbdst.vt == (VT_RECORD | VT_BYREF) && vbdst.pvRecord != NULL,
              "VARIANT_UserUnmarshal(VT_RECORD|VT_BYREF) happy");
        pVarFree(&flags, &vbdst);
        free(bwire);
    }
}

/* ================================================================== 4. dcomp effect compile + 5. imm */
static void test_dcomp_and_imm(void)
{
    HMODULE hdc = LoadLibraryA("dcomp.dll");
    if (hdc) {
        typedef HRESULT (WINAPI *ced_t)(void *, void **);
        ced_t pCreate  = (ced_t)GetProcAddress(hdc, "CreateEffectDescription");
        ced_t pCompile = (ced_t)GetProcAddress(hdc, "CompileEffectDescription");
        CHECK(pCreate && pCompile, "dcomp effect exports");
        if (pCreate && pCompile) {
            IUnknown *desc = NULL, *compiled = NULL;
            HRESULT hr = pCreate(NULL, (void **)&desc);
            CHECK(hr == S_OK && desc != NULL, "CreateEffectDescription hr=0x%08lx", (unsigned long)hr);
            if (desc) {
                hr = pCompile(desc, (void **)&compiled);
                CHECK(hr == S_OK && compiled != NULL, "CompileEffectDescription hr=0x%08lx", (unsigned long)hr);
                if (compiled) IUnknown_Release(compiled);
                IUnknown_Release(desc);
            }
        }
    }

    HMODULE himm = LoadLibraryA("imm32.dll");
    if (himm) {
        typedef HANDLE (WINAPI *icc_t)(void);
        typedef BOOL   (WINAPI *idc_t)(HANDLE);
        typedef DWORD  (WINAPI *ipm_t)(HANDLE);
        icc_t pCr = (icc_t)GetProcAddress(himm, "ImmCreateContext");
        idc_t pDs = (idc_t)GetProcAddress(himm, "ImmDestroyContext");
        ipm_t pPm = (ipm_t)GetProcAddress(himm, "ImmPutImeMenuItemsIntoMappedFile");
        if (pCr && pDs && pPm) {
            HANDLE himc = pCr();
            CHECK(himc != NULL, "ImmCreateContext");
            if (himc) {
                DWORD n = pPm(himc);
                CHECK(n == 0 || n < 4096, "ImmPutImeMenuItemsIntoMappedFile clean (%lu)", (unsigned long)n);
                pDs(himc);
            }
        }
    }
}

/* ================================================================== 6. loader_api EnumResource* (Class 4) */
static LPCWSTR g_first_type_w = NULL;
static WCHAR g_first_type_buf[128];
static int g_enum_hits = 0;

static void nested_win32_probe(void)
{
    MEMORY_BASIC_INFORMATION mbi;
    (void)GetCurrentThreadId();
    (void)VirtualQuery((void *)nested_win32_probe, &mbi, sizeof(mbi));
}

static BOOL CALLBACK enum_types_w_ok(HMODULE h, LPWSTR t, LONG_PTR p)
{
    (void)h; (void)p;
    nested_win32_probe();
    if (!g_first_type_w) {
        if ((uintptr_t)t >> 16) {
            wcsncpy(g_first_type_buf, t, 127);
            g_first_type_buf[127] = 0;
            g_first_type_w = g_first_type_buf;
        } else {
            g_first_type_w = t;
        }
    }
    g_enum_hits++;
    return FALSE; /* stop after 1 */
}
static BOOL CALLBACK enum_types_w_fault(HMODULE h, LPWSTR t, LONG_PTR p)
{
    (void)h; (void)t; (void)p;
    nested_win32_probe();
    RaiseException(STATUS_ACCESS_VIOLATION, 0, 0, NULL);
    return TRUE;
}
static BOOL CALLBACK enum_types_a_ok(HMODULE h, LPSTR t, LONG_PTR p)
{
    (void)h; (void)t; (void)p;
    nested_win32_probe();
    g_enum_hits++;
    return FALSE;
}
static BOOL CALLBACK enum_types_a_fault(HMODULE h, LPSTR t, LONG_PTR p)
{
    (void)h; (void)t; (void)p;
    nested_win32_probe();
    RaiseException(STATUS_ACCESS_VIOLATION, 0, 0, NULL);
    return TRUE;
}
static BOOL CALLBACK enum_names_w_ok(HMODULE h, LPCWSTR t, LPWSTR n, LONG_PTR p)
{
    (void)h; (void)t; (void)n; (void)p;
    nested_win32_probe();
    g_enum_hits++;
    return FALSE;
}
static BOOL CALLBACK enum_names_w_fault(HMODULE h, LPCWSTR t, LPWSTR n, LONG_PTR p)
{
    (void)h; (void)t; (void)n; (void)p;
    nested_win32_probe();
    RaiseException(STATUS_ACCESS_VIOLATION, 0, 0, NULL);
    return TRUE;
}
static BOOL CALLBACK enum_names_a_ok(HMODULE h, LPCSTR t, LPSTR n, LONG_PTR p)
{
    (void)h; (void)t; (void)n; (void)p;
    nested_win32_probe();
    g_enum_hits++;
    return FALSE;
}
static BOOL CALLBACK enum_names_a_fault(HMODULE h, LPCSTR t, LPSTR n, LONG_PTR p)
{
    (void)h; (void)t; (void)n; (void)p;
    nested_win32_probe();
    RaiseException(STATUS_ACCESS_VIOLATION, 0, 0, NULL);
    return TRUE;
}

static void test_loader_enum_res(void)
{
    HMODULE hm = LoadLibraryW(L"user32.dll");
    CHECK(hm != NULL, "LoadLibraryW(user32.dll)");
    if (!hm) return;

    g_first_type_w = NULL;
    g_enum_hits = 0;
    SetLastError(0);
    BOOL ok = EnumResourceTypesW(hm, enum_types_w_ok, 0);
    CHECK(!ok && GetLastError() == 15106 /* ERROR_RESOURCE_ENUM_USER_STOP */ && g_enum_hits == 1,
          "EnumResourceTypesW user stop (ok=%d le=%lu hits=%d)", (int)ok, (unsigned long)GetLastError(), g_enum_hits);

    SetLastError(0);
    ok = EnumResourceTypesW(hm, enum_types_w_fault, 0);
    CHECK(!ok && GetLastError() == ERROR_NOACCESS,
          "EnumResourceTypesW SEH caught (ok=%d le=%lu)", (int)ok, (unsigned long)GetLastError());

    g_enum_hits = 0;
    SetLastError(0);
    ok = EnumResourceTypesA(hm, enum_types_a_ok, 0);
    CHECK(!ok && GetLastError() == 15106 && g_enum_hits == 1,
          "EnumResourceTypesA user stop (ok=%d le=%lu hits=%d)", (int)ok, (unsigned long)GetLastError(), g_enum_hits);

    SetLastError(0);
    ok = EnumResourceTypesA(hm, enum_types_a_fault, 0);
    CHECK(!ok && GetLastError() == ERROR_NOACCESS,
          "EnumResourceTypesA SEH caught (ok=%d le=%lu)", (int)ok, (unsigned long)GetLastError());

    if (g_first_type_w) {
        g_enum_hits = 0;
        SetLastError(0);
        ok = EnumResourceNamesW(hm, g_first_type_w, enum_names_w_ok, 0);
        CHECK(!ok && GetLastError() == 15106 && g_enum_hits == 1,
              "EnumResourceNamesW user stop (ok=%d le=%lu hits=%d)", (int)ok, (unsigned long)GetLastError(), g_enum_hits);

        SetLastError(0);
        ok = EnumResourceNamesW(hm, g_first_type_w, enum_names_w_fault, 0);
        CHECK(!ok && GetLastError() == ERROR_NOACCESS,
              "EnumResourceNamesW SEH caught (ok=%d le=%lu)", (int)ok, (unsigned long)GetLastError());

        char type_a_buf[128];
        LPCSTR type_a = NULL;
        if ((uintptr_t)g_first_type_w >> 16) {
            WideCharToMultiByte(CP_ACP, 0, g_first_type_w, -1, type_a_buf, sizeof(type_a_buf), NULL, NULL);
            type_a = type_a_buf;
        } else {
            type_a = (LPCSTR)g_first_type_w;
        }
        g_enum_hits = 0;
        SetLastError(0);
        ok = EnumResourceNamesA(hm, type_a, enum_names_a_ok, 0);
        CHECK(!ok && GetLastError() == 15106 && g_enum_hits == 1,
              "EnumResourceNamesA user stop (ok=%d le=%lu hits=%d)", (int)ok, (unsigned long)GetLastError(), g_enum_hits);

        SetLastError(0);
        ok = EnumResourceNamesA(hm, type_a, enum_names_a_fault, 0);
        CHECK(!ok && GetLastError() == ERROR_NOACCESS,
              "EnumResourceNamesA SEH caught (ok=%d le=%lu)", (int)ok, (unsigned long)GetLastError());
    }
}

/* ================================================================== 7. user32 TIMERPROC & dual_dispatch */
static volatile int g_timer_fired = 0;
static void CALLBACK test_timer_proc(HWND h, UINT m, UINT_PTR id, DWORD t)
{
    (void)h; (void)m; (void)id; (void)t;
    nested_win32_probe();
    g_timer_fired++;
}

static void test_timer_and_dual_dispatch(void)
{
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H23C1TimerWin";
    RegisterClassW(&wc);
    HWND hw = CreateWindowExW(0, L"H23C1TimerWin", L"T", WS_OVERLAPPED,
                              0, 0, 100, 100, NULL, NULL, wc.hInstance, NULL);
    CHECK(hw != NULL, "CreateWindowW timer win");
    if (hw) {
        g_timer_fired = 0;
        UINT_PTR tid = SetTimer(hw, 77, 10, test_timer_proc);
        CHECK(tid != 0, "SetTimer");
        DWORD t0 = GetTickCount();
        MSG msg;
        while (!g_timer_fired && GetTickCount() - t0 < 2000) {
            if (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            } else {
                Sleep(5);
            }
        }
        KillTimer(hw, 77);
        DestroyWindow(hw);
        CHECK(g_timer_fired >= 1, "TIMERPROC fired (%d)", g_timer_fired);
    }

    /* dual_dispatch(w == nullptr) fallback */
    WNDCLASSW bwc = { 0 };
    if (GetClassInfoW(NULL, L"Button", &bwc) && bwc.lpfnWndProc) {
        LRESULT r = CallWindowProcW(bwc.lpfnWndProc, NULL, WM_NULL, 0, 0);
        CHECK(r == 0, "dual_dispatch(NULL) returned cleanly (%ld)", (long)r);
    }
}

/* ================================================================== 8. marshal extconn + STA CF + IMessageFilter */
typedef struct {
    IClassFactory cf;
    IExternalConnection ec;
    volatile LONG refs;
    volatile LONG add_conn;
    volatile LONG rel_conn;
    volatile LONG lock_calls;
} StaCfObj;

static StaCfObj *cf_from_ec(IExternalConnection *p)
{
    return (StaCfObj *)((char *)p - offsetof(StaCfObj, ec));
}
static HRESULT WINAPI stacf_qi(IClassFactory *p, REFIID iid, void **out)
{
    StaCfObj *s = (StaCfObj *)p;
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IClassFactory)) {
        InterlockedIncrement(&s->refs);
        *out = &s->cf;
        return S_OK;
    }
    if (IsEqualGUID(iid, &IID_IExternalConnection)) {
        InterlockedIncrement(&s->refs);
        *out = &s->ec;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI stacf_addref(IClassFactory *p) { return (ULONG)InterlockedIncrement(&((StaCfObj *)p)->refs); }
static ULONG WINAPI stacf_release(IClassFactory *p) { return (ULONG)InterlockedDecrement(&((StaCfObj *)p)->refs); }
static HRESULT WINAPI stacf_create(IClassFactory *p, IUnknown *outer, REFIID iid, void **out)
{
    (void)p; (void)outer; (void)iid;
    if (out) *out = NULL;
    return E_NOINTERFACE;
}
static HRESULT WINAPI stacf_lock(IClassFactory *p, BOOL fLock)
{
    (void)fLock;
    nested_win32_probe();
    InterlockedIncrement(&((StaCfObj *)p)->lock_calls);
    return S_OK;
}
static HRESULT WINAPI staec_qi(IExternalConnection *p, REFIID iid, void **out) { return stacf_qi(&cf_from_ec(p)->cf, iid, out); }
static ULONG WINAPI staec_addref(IExternalConnection *p) { return stacf_addref(&cf_from_ec(p)->cf); }
static ULONG WINAPI staec_release(IExternalConnection *p) { return stacf_release(&cf_from_ec(p)->cf); }
static DWORD WINAPI staec_addconn(IExternalConnection *p, DWORD extconn, DWORD res)
{
    (void)extconn; (void)res;
    nested_win32_probe();
    return (DWORD)InterlockedIncrement(&cf_from_ec(p)->add_conn);
}
static DWORD WINAPI staec_relconn(IExternalConnection *p, DWORD extconn, DWORD res, BOOL last)
{
    (void)extconn; (void)res; (void)last;
    nested_win32_probe();
    return (DWORD)InterlockedIncrement(&cf_from_ec(p)->rel_conn);
}
static IClassFactoryVtbl g_stacf_vtbl = { stacf_qi, stacf_addref, stacf_release, stacf_create, stacf_lock };
static IExternalConnectionVtbl g_staec_vtbl = { staec_qi, staec_addref, staec_release, staec_addconn, staec_relconn };

typedef struct {
    IMessageFilter iface;
    volatile LONG refs;
    volatile LONG incoming_hits;
    volatile LONG retry_hits;
    int reject_once;
} TestMsgFilter;

static HRESULT WINAPI tmf_qi(IMessageFilter *p, REFIID iid, void **out)
{
    TestMsgFilter *s = (TestMsgFilter *)p;
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IMessageFilter)) {
        InterlockedIncrement(&s->refs);
        *out = p;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI tmf_addref(IMessageFilter *p) { return (ULONG)InterlockedIncrement(&((TestMsgFilter *)p)->refs); }
static ULONG WINAPI tmf_release(IMessageFilter *p) { return (ULONG)InterlockedDecrement(&((TestMsgFilter *)p)->refs); }
static DWORD WINAPI tmf_incoming(IMessageFilter *p, DWORD ct, HTASK caller, DWORD tc, LPINTERFACEINFO info)
{
    (void)ct; (void)caller; (void)tc; (void)info;
    TestMsgFilter *s = (TestMsgFilter *)p;
    nested_win32_probe();
    LONG hit = InterlockedIncrement(&s->incoming_hits);
    if (s->reject_once && hit == 1) return SERVERCALL_RETRYLATER;
    return SERVERCALL_ISHANDLED;
}
static DWORD WINAPI tmf_retry(IMessageFilter *p, HTASK callee, DWORD tc, DWORD rt)
{
    (void)callee; (void)tc; (void)rt;
    TestMsgFilter *s = (TestMsgFilter *)p;
    nested_win32_probe();
    InterlockedIncrement(&s->retry_hits);
    return 10; /* retry after 10ms */
}
static DWORD WINAPI tmf_pending(IMessageFilter *p, HTASK callee, DWORD tc, DWORD pt)
{
    (void)p; (void)callee; (void)tc; (void)pt;
    return PENDINGMSG_WAITDEFPROCESS;
}
static IMessageFilterVtbl g_tmf_vtbl = { tmf_qi, tmf_addref, tmf_release, tmf_incoming, tmf_retry, tmf_pending };

struct sta_srv_ctx {
    HANDLE ready_ev;
    HANDLE stop_ev;
    IStream *stm;
    StaCfObj obj;
    TestMsgFilter srv_mf;
};

static DWORD WINAPI sta_srv_thread(void *arg)
{
    struct sta_srv_ctx *c = (struct sta_srv_ctx *)arg;
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    IMessageFilter *prev = NULL;
    CoRegisterMessageFilter(&c->srv_mf.iface, &prev);
    if (prev) IMessageFilter_Release(prev);

    CoMarshalInterThreadInterfaceInStream(&IID_IClassFactory, (IUnknown *)&c->obj.cf, &c->stm);
    SetEvent(c->ready_ev);

    while (WaitForSingleObject(c->stop_ev, 0) != WAIT_OBJECT_0) {
        MSG msg;
        while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        MsgWaitForMultipleObjects(1, &c->stop_ev, FALSE, 50, QS_ALLINPUT);
    }

    CoRegisterMessageFilter(NULL, &prev);
    if (prev) IMessageFilter_Release(prev);
    CoUninitialize();
    return 0;
}

static void test_marshal_sta_extconn(void)
{
    struct sta_srv_ctx c;
    memset(&c, 0, sizeof(c));
    c.obj.cf.lpVtbl = &g_stacf_vtbl;
    c.obj.ec.lpVtbl = &g_staec_vtbl;
    c.obj.refs = 1;
    c.srv_mf.iface.lpVtbl = &g_tmf_vtbl;
    c.srv_mf.refs = 1;
    c.srv_mf.reject_once = 1;
    c.ready_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    c.stop_ev  = CreateEventW(NULL, TRUE, FALSE, NULL);

    HANDLE th = CreateThread(NULL, 0, sta_srv_thread, &c, 0, NULL);
    CHECK(th != NULL, "CreateThread STA server");
    if (!th) return;
    CHECK(WaitForSingleObject(c.ready_ev, 2000) == WAIT_OBJECT_0 && c.stm != NULL, "STA server ready");

    TestMsgFilter cli_mf;
    memset(&cli_mf, 0, sizeof(cli_mf));
    cli_mf.iface.lpVtbl = &g_tmf_vtbl;
    cli_mf.refs = 1;
    IMessageFilter *prev = NULL;
    CoRegisterMessageFilter(&cli_mf.iface, &prev);
    if (prev) IMessageFilter_Release(prev);

    IClassFactory *proxy = NULL;
    HRESULT hr = CoGetInterfaceAndReleaseStream(c.stm, &IID_IClassFactory, (void **)&proxy);
    CHECK(hr == S_OK && proxy != NULL, "CoGetInterfaceAndReleaseStream hr=0x%08lx", (unsigned long)hr);
    if (proxy) {
        hr = IClassFactory_LockServer(proxy, TRUE);
        CHECK(hr == S_OK, "STA IClassFactory::LockServer hr=0x%08lx", (unsigned long)hr);
        IClassFactory_Release(proxy);
    }

    CoRegisterMessageFilter(NULL, &prev);
    if (prev) IMessageFilter_Release(prev);
    SetEvent(c.stop_ev);
    WaitForSingleObject(th, 2000);
    CloseHandle(th);
    CloseHandle(c.ready_ev);
    CloseHandle(c.stop_ev);

    CHECK(c.obj.add_conn >= 1, "IExternalConnection::AddConnection hit (%ld)", (long)c.obj.add_conn);
    CHECK(c.obj.rel_conn >= 1, "IExternalConnection::ReleaseConnection hit (%ld)", (long)c.obj.rel_conn);
    CHECK(c.obj.lock_calls == 1, "STA IClassFactory::LockServer hit (%ld)", (long)c.obj.lock_calls);
    CHECK(c.srv_mf.incoming_hits >= 2, "IMessageFilter::HandleInComingCall hit (%ld)", (long)c.srv_mf.incoming_hits);
    CHECK(cli_mf.retry_hits >= 1, "IMessageFilter::RetryRejectedCall hit (%ld)", (long)cli_mf.retry_hits);
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    test_wimgapi();
    test_user32_print();
    test_usrmarshal();
    test_dcomp_and_imm();
    test_loader_enum_res();
    test_timer_and_dual_dispatch();
    test_marshal_sta_extconn();
    CoUninitialize();

    if (g_fails) {
        fprintf(stderr, "TEST_H23_SYS_C1_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H23_SYS_C1_1440 OK\n");
    return 0;
}
