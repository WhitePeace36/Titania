/* Regression test for SE-2 remaining 4 callback exception/longjmp unwind-leak sites:
 *   1. comctl32.cpp: call_chain (running vector) + subclass_wndproc (active_calls/ref/uninstall)
 *   2. file_path.cpp: copy_file (h1/h2 handles, buf, dest cleanup) in CopyFileExW & CopyFile2
 *   3. gdiplus_metafile.cpp: enumerate (enumerating, busy, play_depth, end_play_ctx, bits)
 *   4. treeview.cpp: update_scroll / insert (in_scroll) + TVM_DELETEITEM(TVI_ROOT) (deleting) */
#define _WIN32_WINNT 0x0602
#include <windows.h>
#include <commctrl.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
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

/* ==================================================================
 * 1. comctl32.cpp: call_chain / subclass_wndproc unwind leak
 * ================================================================== */
#define WM_SUB_TEST (WM_USER + 10)
static jmp_buf g_sub_jb;
static jmp_buf g_sub_inner_jb;
static volatile int g_sub_mode;   /* 0=normal, 1=inner longjmp out, 2=outer longjmp out, 3=inner longjmp to outer */
static volatile int g_orig_hits, g_inner_hits, g_outer_hits;

static LRESULT CALLBACK sub_orig_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_SUB_TEST) {
        g_orig_hits++;
        return 0x1234;
    }
    return DefWindowProcW(h, m, w, l);
}

static LRESULT CALLBACK sub_inner_proc(HWND h, UINT m, WPARAM w, LPARAM l, UINT_PTR id, DWORD_PTR ref)
{
    (void)id; (void)ref;
    if (m == WM_SUB_TEST) {
        g_inner_hits++;
        if (g_sub_mode == 1) longjmp(g_sub_jb, 1);
        if (g_sub_mode == 3) {
            g_sub_mode = 0;
            longjmp(g_sub_inner_jb, 1);
        }
        return DefSubclassProc(h, m, w, l) + 1;
    }
    return DefSubclassProc(h, m, w, l);
}

static LRESULT CALLBACK sub_outer_proc(HWND h, UINT m, WPARAM w, LPARAM l, UINT_PTR id, DWORD_PTR ref)
{
    (void)id; (void)ref;
    if (m == WM_SUB_TEST) {
        g_outer_hits++;
        if (g_sub_mode == 2) longjmp(g_sub_jb, 2);
        if (g_sub_mode == 3) {
            if (!setjmp(g_sub_inner_jb)) {
                return DefSubclassProc(h, m, w, l) + 10;
            }
            /* Caught inner longjmp inside outer: outer's running entry must still be intact */
            return DefSubclassProc(h, m, w, l) + 20;
        }
        return DefSubclassProc(h, m, w, l) + 10;
    }
    return DefSubclassProc(h, m, w, l);
}

static LRESULT CALLBACK sub_self_remove_proc(HWND h, UINT m, WPARAM w, LPARAM l, UINT_PTR id, DWORD_PTR ref)
{
    (void)ref;
    if (m == WM_SUB_TEST) {
        RemoveWindowSubclass(h, sub_self_remove_proc, id);
        longjmp(g_sub_jb, 4);
    }
    return DefSubclassProc(h, m, w, l);
}

static void test_comctl32_subclass(void)
{
    WNDCLASSW wc = {0};
    wc.lpfnWndProc = sub_orig_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"Se2SubCls";
    RegisterClassW(&wc);

    HWND h = CreateWindowExW(0, L"Se2SubCls", L"", WS_OVERLAPPEDWINDOW, 0, 0, 100, 100, NULL, NULL, wc.hInstance, NULL);
    CHECK(h != NULL, "sub: CreateWindowExW failed");
    if (!h) return;

    CHECK(SetWindowSubclass(h, sub_inner_proc, 1, 0x11), "sub: SetWindowSubclass inner");
    CHECK(SetWindowSubclass(h, sub_outer_proc, 2, 0x22), "sub: SetWindowSubclass outer");

    /* 1a: outer subclass longjmps out of call_chain & subclass_wndproc */
    g_orig_hits = g_inner_hits = g_outer_hits = 0;
    g_sub_mode = 2;
    int j = setjmp(g_sub_jb);
    if (!j) SendMessageW(h, WM_SUB_TEST, 0, 0);
    CHECK(j == 2 && g_outer_hits == 1 && g_inner_hits == 0, "sub 1a: expected outer longjmp (j=%d o=%d i=%d)", j, (int)g_outer_hits, (int)g_inner_hits);

    /* Calling DefSubclassProc outside any active subclass must NOT see a leaked running entry */
    g_sub_mode = 0;
    g_orig_hits = g_inner_hits = g_outer_hits = 0;
    LRESULT r = DefSubclassProc(h, WM_SUB_TEST, 0, 0);
    CHECK(r == 0x1234 && g_orig_hits == 1 && g_inner_hits == 0 && g_outer_hits == 0,
          "sub 1a: DefSubclassProc leaked running entry (r=0x%lx orig=%d inner=%d outer=%d)",
          (unsigned long)r, (int)g_orig_hits, (int)g_inner_hits, (int)g_outer_hits);

    /* 1b: inner subclass longjmps out of nested outer->DefSubclassProc->inner */
    g_orig_hits = g_inner_hits = g_outer_hits = 0;
    g_sub_mode = 1;
    j = setjmp(g_sub_jb);
    if (!j) SendMessageW(h, WM_SUB_TEST, 0, 0);
    CHECK(j == 1 && g_outer_hits == 1 && g_inner_hits == 1, "sub 1b: expected inner longjmp (j=%d o=%d i=%d)", j, (int)g_outer_hits, (int)g_inner_hits);

    /* Verify normal chain still works cleanly */
    g_sub_mode = 0;
    g_orig_hits = g_inner_hits = g_outer_hits = 0;
    r = SendMessageW(h, WM_SUB_TEST, 0, 0);
    CHECK(r == 0x1234 + 1 + 10 && g_orig_hits == 1 && g_inner_hits == 1 && g_outer_hits == 1,
          "sub 1b: normal call after nested unwind failed (r=0x%lx orig=%d inner=%d outer=%d)",
          (unsigned long)r, (int)g_orig_hits, (int)g_inner_hits, (int)g_outer_hits);

    /* 1c: inner longjmps back into outer's setjmp, then outer calls DefSubclassProc again */
    g_orig_hits = g_inner_hits = g_outer_hits = 0;
    g_sub_mode = 3;
    r = SendMessageW(h, WM_SUB_TEST, 0, 0);
    CHECK(r == 0x1234 + 1 + 20 && g_outer_hits == 1 && g_inner_hits == 2 && g_orig_hits == 1,
          "sub 1c: inner->outer recovery failed (r=0x%lx o=%d i=%d orig=%d)",
          (unsigned long)r, (int)g_outer_hits, (int)g_inner_hits, (int)g_orig_hits);

    /* 1d: RemoveWindowSubclass must actually uninstall subclass_wndproc (proves active_calls == 0) */
    CHECK(RemoveWindowSubclass(h, sub_outer_proc, 2), "sub 1d: RemoveWindowSubclass outer");
    CHECK(RemoveWindowSubclass(h, sub_inner_proc, 1), "sub 1d: RemoveWindowSubclass inner");
    LONG_PTR cur_wp = GetWindowLongPtrW(h, GWLP_WNDPROC);
    CHECK(cur_wp == (LONG_PTR)sub_orig_proc,
          "sub 1d: GWLP_WNDPROC not restored after removal (cur=%p expect=%p -> active_calls leaked!)",
          (void *)cur_wp, (void *)sub_orig_proc);
    CHECK(GetPropW(h, L"CC32SubclassInfo") == NULL, "sub 1d: CC32SubclassInfo prop still set");

    /* 1e: deferred uninstall on unwind (RemoveWindowSubclass inside callback + longjmp restores GWLP_WNDPROC) */
    CHECK(SetWindowSubclass(h, sub_self_remove_proc, 3, 0x33), "sub 1e: SetWindowSubclass self_remove");
    j = setjmp(g_sub_jb);
    if (!j) SendMessageW(h, WM_SUB_TEST, 0, 0);
    CHECK(j == 4, "sub 1e: expected self_remove longjmp (j=%d)", j);
    cur_wp = GetWindowLongPtrW(h, GWLP_WNDPROC);
    CHECK(cur_wp == (LONG_PTR)sub_orig_proc,
          "sub 1e: deferred uninstall did not restore GWLP_WNDPROC on unwind (cur=%p expect=%p)",
          (void *)cur_wp, (void *)sub_orig_proc);
    CHECK(GetPropW(h, L"CC32SubclassInfo") == NULL, "sub 1e: CC32SubclassInfo prop still set after deferred unwind");

    DestroyWindow(h);
    UnregisterClassW(L"Se2SubCls", wc.hInstance);
}

/* ==================================================================
 * 2. file_path.cpp: copy_file unwind leak (CopyFileExW + CopyFile2 + SEH)
 * ================================================================== */
static jmp_buf g_copy_jb;
static volatile int g_copy_mode;   /* 0=continue, 1=longjmp, 2=RaiseException */
static volatile int g_copy_hits;

static DWORD CALLBACK copy_ex_cb(LARGE_INTEGER total, LARGE_INTEGER done, LARGE_INTEGER sz, LARGE_INTEGER sd,
                                 DWORD stream, DWORD reason, HANDLE src, HANDLE dst, LPVOID data)
{
    (void)total; (void)done; (void)sz; (void)sd; (void)stream; (void)reason; (void)src; (void)dst; (void)data;
    g_copy_hits++;
    if (g_copy_mode == 1) longjmp(g_copy_jb, 1);
    if (g_copy_mode == 2) RaiseException(0xE0001440u, 0, 0, NULL);
    return PROGRESS_CONTINUE;
}

typedef enum { C2_CONT = 0 } C2_ACTION;
typedef struct {
    DWORD dwSize, dwCopyFlags;
    BOOL *pfCancel;
    int (CALLBACK *pProgressRoutine)(const void *msg, void *ctx);
    void *pvCallbackContext;
} C2_PARAMS;
typedef HRESULT (WINAPI *pfnCopyFile2_t)(PCWSTR, PCWSTR, C2_PARAMS *);

static int CALLBACK copy2_cb(const void *msg, void *ctx)
{
    (void)msg; (void)ctx;
    g_copy_hits++;
    if (g_copy_mode == 1) longjmp(g_copy_jb, 2);
    return 0;
}

struct copy_seh_arg {
    const WCHAR *src;
    const WCHAR *dst;
};
static void copy_seh_fn(void *p)
{
    struct copy_seh_arg *a = (struct copy_seh_arg *)p;
    CopyFileExW(a->src, a->dst, copy_ex_cb, NULL, NULL, 0);
}

static void check_no_copy_leak(const char *tag, const WCHAR *src, const WCHAR *dst, DWORD h_before)
{
    DWORD h_after = 0;
    CHECK(GetProcessHandleCount(GetCurrentProcess(), &h_after), "%s: GetProcessHandleCount failed", tag);
    CHECK(h_after == h_before, "%s: leaked handles (before=%lu after=%lu)", tag, (unsigned long)h_before, (unsigned long)h_after);

    /* Exclusive open of src fails with ERROR_SHARING_VIOLATION if h1 leaked */
    HANDLE hs = CreateFileW(src, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hs != INVALID_HANDLE_VALUE, "%s: src locked by leaked handle (err=%lu)", tag, (unsigned long)GetLastError());
    if (hs != INVALID_HANDLE_VALUE) CloseHandle(hs);

    /* dst should either be cleaned up or deletable immediately (never locked with ERROR_SHARING_VIOLATION) */
    DWORD attr = GetFileAttributesW(dst);
    if (attr != INVALID_FILE_ATTRIBUTES) {
        CHECK(DeleteFileW(dst), "%s: DeleteFileW(dst) failed (err=%lu -> h2 leaked!)", tag, (unsigned long)GetLastError());
    }
    /* Verify we can immediately create & delete dst cleanly */
    HANDLE hd = CreateFileW(dst, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hd != INVALID_HANDLE_VALUE, "%s: recreate dst failed (err=%lu)", tag, (unsigned long)GetLastError());
    if (hd != INVALID_HANDLE_VALUE) CloseHandle(hd);
    CHECK(DeleteFileW(dst), "%s: cleanup dst failed (err=%lu)", tag, (unsigned long)GetLastError());
}

static void test_copy_file(void)
{
    WCHAR tmp[MAX_PATH], dir[MAX_PATH], src[MAX_PATH], dst1[MAX_PATH], dst2[MAX_PATH], dst3[MAX_PATH];
    CHECK(GetTempPathW(MAX_PATH, tmp) > 0, "copy: GetTempPathW");
    swprintf(dir, MAX_PATH, L"%lsse2_copy_%lu", tmp, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(dir, NULL);
    swprintf(src, MAX_PATH, L"%ls\\src.bin", dir);
    swprintf(dst1, MAX_PATH, L"%ls\\dst1.bin", dir);
    swprintf(dst2, MAX_PATH, L"%ls\\dst2.bin", dir);
    swprintf(dst3, MAX_PATH, L"%ls\\dst3.bin", dir);

    HANDLE hf = CreateFileW(src, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "copy: create src");
    if (hf == INVALID_HANDLE_VALUE) return;
    char *data = (char *)malloc(65536);
    memset(data, 0x5A, 65536);
    DWORD wr = 0;
    WriteFile(hf, data, 65536, &wr, NULL);
    CloseHandle(hf);
    free(data);

    DWORD h_before = 0;
    CHECK(GetProcessHandleCount(GetCurrentProcess(), &h_before), "copy: GetProcessHandleCount before");

    /* 2a: CopyFileExW + longjmp */
    g_copy_hits = 0;
    g_copy_mode = 1;
    int j = setjmp(g_copy_jb);
    if (!j) CopyFileExW(src, dst1, copy_ex_cb, NULL, NULL, 0);
    CHECK(j == 1 && g_copy_hits == 1, "copy 2a: longjmp not triggered (j=%d hits=%d)", j, (int)g_copy_hits);
    check_no_copy_leak("copy 2a (CopyFileExW longjmp)", src, dst1, h_before);

    /* 2b: CopyFile2 + longjmp */
    pfnCopyFile2_t pCopyFile2 = (pfnCopyFile2_t)GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "CopyFile2");
    if (!pCopyFile2) {
        HMODULE kb = GetModuleHandleW(L"kernelbase.dll");
        if (kb) pCopyFile2 = (pfnCopyFile2_t)GetProcAddress(kb, "CopyFile2");
    }
    CHECK(pCopyFile2 != NULL, "copy 2b: CopyFile2 not found");
    if (pCopyFile2) {
        C2_PARAMS ep = { sizeof(ep), 0, NULL, copy2_cb, NULL };
        g_copy_hits = 0;
        g_copy_mode = 1;
        j = setjmp(g_copy_jb);
        if (!j) pCopyFile2(src, dst2, &ep);
        CHECK(j == 2 && g_copy_hits == 1, "copy 2b: CopyFile2 longjmp not triggered (j=%d hits=%d)", j, (int)g_copy_hits);
        check_no_copy_leak("copy 2b (CopyFile2 longjmp)", src, dst2, h_before);
    }

    /* 2c: CopyFileExW + SEH RaiseException */
    struct seh_node sn = {0, 0};
    struct copy_seh_arg arg = { src, dst3 };
    g_copy_hits = 0;
    g_copy_mode = 2;
    int caught = seh_call(copy_seh_fn, &arg, &sn);
    CHECK(caught == 1 && sn.code == 0xE0001440u, "copy 2c: SEH not caught (caught=%d code=0x%lx)", caught, (unsigned long)sn.code);
    check_no_copy_leak("copy 2c (CopyFileExW SEH)", src, dst3, h_before);

    /* 2d: Normal CopyFileExW still succeeds and leaks no handles */
    g_copy_hits = 0;
    g_copy_mode = 0;
    CHECK(CopyFileExW(src, dst1, copy_ex_cb, NULL, NULL, 0), "copy 2d: normal CopyFileExW failed (err=%lu)", (unsigned long)GetLastError());
    CHECK(g_copy_hits >= 1, "copy 2d: progress cb never called");
    DWORD h_end = 0;
    GetProcessHandleCount(GetCurrentProcess(), &h_end);
    CHECK(h_end == h_before, "copy 2d: handle count mismatch (before=%lu after=%lu)", (unsigned long)h_before, (unsigned long)h_end);

    CHECK(DeleteFileW(dst1), "copy cleanup: DeleteFileW(dst1)");
    CHECK(DeleteFileW(src), "copy cleanup: DeleteFileW(src)");
    RemoveDirectoryW(dir);
}

/* ==================================================================
 * 3. gdiplus_metafile.cpp: GdipEnumerateMetafile* unwind leak
 * ================================================================== */
typedef int GpStatus;
typedef struct { UINT GdiplusVersion; void *DebugEventCallback; BOOL SuppressBackgroundThread; BOOL SuppressExternalCodecs; } GdiplusStartupInput_;
typedef struct { INT X, Y; } GpPoint_;
typedef BOOL (WINAPI *GpEnumProc_)(INT type, UINT flags, UINT size, const BYTE *data, void *user);

static jmp_buf g_gp_jb;
static volatile int g_gp_mode;   /* 0=continue, 1=longjmp, 2=RaiseException */
static volatile int g_gp_hits;

static BOOL WINAPI gp_enum_cb(INT type, UINT flags, UINT size, const BYTE *data, void *user)
{
    (void)type; (void)flags; (void)size; (void)data; (void)user;
    g_gp_hits++;
    if (g_gp_mode == 1) longjmp(g_gp_jb, 1);
    if (g_gp_mode == 2) RaiseException(0xE0001441u, 0, 0, NULL);
    return TRUE;
}

typedef GpStatus (WINAPI *pfnGdipEnumDestPointI_t)(void *g, void *meta, const GpPoint_ *pt, GpEnumProc_ cb, void *user, void *ia);
struct gp_seh_arg {
    pfnGdipEnumDestPointI_t fn;
    void *gfx;
    void *meta;
};
static void gp_seh_fn(void *p)
{
    struct gp_seh_arg *a = (struct gp_seh_arg *)p;
    GpPoint_ pt = { 0, 0 };
    a->fn(a->gfx, a->meta, &pt, gp_enum_cb, NULL, NULL);
}

static void test_gdiplus_metafile(void)
{
    HMODULE gp = LoadLibraryW(L"gdiplus.dll");
    CHECK(gp != NULL, "gp: LoadLibrary(gdiplus.dll)");
    if (!gp) return;

    GpStatus (WINAPI *pStartup)(ULONG_PTR *, const GdiplusStartupInput_ *, void *) = (void *)GetProcAddress(gp, "GdiplusStartup");
    void (WINAPI *pShutdown)(ULONG_PTR) = (void *)GetProcAddress(gp, "GdiplusShutdown");
    GpStatus (WINAPI *pCreateFromEmf)(HENHMETAFILE, BOOL, void **) = (void *)GetProcAddress(gp, "GdipCreateMetafileFromEmf");
    GpStatus (WINAPI *pCreateBmp)(INT, INT, INT, INT, BYTE *, void **) = (void *)GetProcAddress(gp, "GdipCreateBitmapFromScan0");
    GpStatus (WINAPI *pGetGfx)(void *, void **) = (void *)GetProcAddress(gp, "GdipGetImageGraphicsContext");
    pfnGdipEnumDestPointI_t pEnum = (pfnGdipEnumDestPointI_t)GetProcAddress(gp, "GdipEnumerateMetafileDestPointI");
    GpStatus (WINAPI *pDispose)(void *) = (void *)GetProcAddress(gp, "GdipDisposeImage");
    GpStatus (WINAPI *pDelGfx)(void *) = (void *)GetProcAddress(gp, "GdipDeleteGraphics");
    CHECK(pStartup && pShutdown && pCreateFromEmf && pCreateBmp && pGetGfx && pEnum && pDispose && pDelGfx, "gp: resolve exports");
    if (!pStartup || !pShutdown || !pCreateFromEmf || !pCreateBmp || !pGetGfx || !pEnum || !pDispose || !pDelGfx) return;

    ULONG_PTR tok = 0;
    GdiplusStartupInput_ in = { 1, NULL, FALSE, FALSE };
    CHECK(pStartup(&tok, &in, NULL) == 0, "gp: GdiplusStartup");

    RECT rc = { 0, 0, 1000, 1000 };
    HDC emf_dc = CreateEnhMetaFileW(NULL, NULL, &rc, NULL);
    CHECK(emf_dc != NULL, "gp: CreateEnhMetaFileW");
    Rectangle(emf_dc, 1, 1, 20, 20);
    HENHMETAFILE hemf = CloseEnhMetaFile(emf_dc);
    CHECK(hemf != NULL, "gp: CloseEnhMetaFile");

    void *meta = NULL, *bmp = NULL, *gfx = NULL;
    CHECK(pCreateFromEmf(hemf, TRUE, &meta) == 0 && meta != NULL, "gp: GdipCreateMetafileFromEmf");
    CHECK(pCreateBmp(64, 64, 0, 0x26200A /* PixelFormat32bppARGB */, NULL, &bmp) == 0 && bmp != NULL, "gp: GdipCreateBitmapFromScan0");
    CHECK(pGetGfx(bmp, &gfx) == 0 && gfx != NULL, "gp: GdipGetImageGraphicsContext");

    GpPoint_ pt = { 0, 0 };

    /* 3a: 20x longjmp out of GdipEnumerateMetafileDestPointI (tests enumerating, busy, bits, AND play_depth >= 16!) */
    for (int iter = 0; iter < 20; iter++) {
        g_gp_hits = 0;
        g_gp_mode = 1;
        int j = setjmp(g_gp_jb);
        if (!j) {
            GpStatus st = pEnum(gfx, meta, &pt, gp_enum_cb, NULL, NULL);
            CHECK(0, "gp 3a iter %d: expected longjmp, got status %d (enumerating or play_depth leaked!)", iter, st);
            break;
        }
        CHECK(j == 1 && g_gp_hits == 1, "gp 3a iter %d: bad jump (j=%d hits=%d)", iter, j, (int)g_gp_hits);
    }

    /* Must succeed normally after 20 longjmps */
    g_gp_hits = 0;
    g_gp_mode = 0;
    GpStatus st = pEnum(gfx, meta, &pt, gp_enum_cb, NULL, NULL);
    CHECK(st == 0 && g_gp_hits >= 1, "gp 3a: re-enumerate after longjmp failed (st=%d hits=%d)", st, (int)g_gp_hits);

    /* 3b: SEH RaiseException out of GdipEnumerateMetafileDestPointI */
    struct seh_node sn = {0, 0};
    struct gp_seh_arg arg = { pEnum, gfx, meta };
    g_gp_hits = 0;
    g_gp_mode = 2;
    int caught = seh_call(gp_seh_fn, &arg, &sn);
    CHECK(caught == 1 && sn.code == 0xE0001441u, "gp 3b: SEH not caught (caught=%d code=0x%lx)", caught, (unsigned long)sn.code);

    g_gp_hits = 0;
    g_gp_mode = 0;
    st = pEnum(gfx, meta, &pt, gp_enum_cb, NULL, NULL);
    CHECK(st == 0 && g_gp_hits >= 1, "gp 3b: re-enumerate after SEH failed (st=%d hits=%d)", st, (int)g_gp_hits);

    /* 3c: GdipDisposeImage MUST succeed (returns ObjectBusy=4 if busy refcount leaked!) */
    st = pDispose(meta);
    CHECK(st == 0, "gp 3c: GdipDisposeImage(meta) failed (st=%d -> busy refcount leaked!)", st);

    pDelGfx(gfx);
    pDispose(bmp);
    pShutdown(tok);
}

/* ==================================================================
 * 4. treeview.cpp: in_scroll (update_scroll & insert) + deleting unwind leak
 * ================================================================== */
static WNDPROC g_tv_orig_proc;
static jmp_buf g_tv_jb;
static volatile int g_tv_jump_nccalc;
static volatile int g_tv_jump_disp;
static volatile int g_tv_jump_del;
static volatile int g_tv_nccalc_hits;

static LRESULT CALLBACK tv_sub_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_NCCALCSIZE && g_tv_jump_nccalc) {
        g_tv_nccalc_hits++;
        g_tv_jump_nccalc = 0;
        longjmp(g_tv_jb, 1);
    }
    return CallWindowProcW(g_tv_orig_proc, h, m, w, l);
}

static LRESULT CALLBACK tv_parent_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_NOTIFY) {
        NMHDR *nm = (NMHDR *)l;
        if ((nm->code == TVN_GETDISPINFOW || nm->code == TVN_GETDISPINFOA) && g_tv_jump_disp) {
            g_tv_jump_disp = 0;
            longjmp(g_tv_jb, 2);
        }
        if ((nm->code == TVN_DELETEITEMW || nm->code == TVN_DELETEITEMA) && g_tv_jump_del) {
            g_tv_jump_del = 0;
            longjmp(g_tv_jb, 3);
        }
    }
    return DefWindowProcW(h, m, w, l);
}

static HTREEITEM tv_add_child(HWND tv, HTREEITEM parent, const WCHAR *text)
{
    TVINSERTSTRUCTW ins = {0};
    ins.hParent = parent;
    ins.hInsertAfter = TVI_LAST;
    ins.item.mask = TVIF_TEXT;
    ins.item.pszText = (LPWSTR)text;
    return (HTREEITEM)SendMessageW(tv, TVM_INSERTITEMW, 0, (LPARAM)&ins);
}

static HTREEITEM tv_add_item(HWND tv, const WCHAR *text) { return tv_add_child(tv, TVI_ROOT, text); }

static void test_treeview_scroll(void)
{
    INITCOMMONCONTROLSEX icc = { sizeof(icc), ICC_TREEVIEW_CLASSES };
    InitCommonControlsEx(&icc);

    WNDCLASSW wc = {0};
    wc.lpfnWndProc = tv_parent_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"Se2TvParent";
    RegisterClassW(&wc);

    HWND par = CreateWindowExW(0, L"Se2TvParent", L"", WS_OVERLAPPEDWINDOW, 0, 0, 240, 140, NULL, NULL, wc.hInstance, NULL);
    CHECK(par != NULL, "tv: CreateWindowExW parent");
    if (!par) return;

    HWND tv = CreateWindowExW(0, WC_TREEVIEWW, L"", WS_CHILD | WS_VISIBLE | TVS_HASLINES | TVS_HASBUTTONS,
                              0, 0, 160, 64, par, (HMENU)101, wc.hInstance, NULL);
    CHECK(tv != NULL, "tv: CreateWindowExW SysTreeView32");
    if (!tv) { DestroyWindow(par); return; }

    g_tv_orig_proc = (WNDPROC)SetWindowLongPtrW(tv, GWLP_WNDPROC, (LONG_PTR)tv_sub_proc);

    /* 4a: longjmp out of update_scroll's SetScrollInfo_ (triggered by WM_SETREDRAW(TRUE)) */
    SendMessageW(tv, WM_SETREDRAW, FALSE, 0);
    for (int i = 0; i < 15; i++) tv_add_item(tv, L"Item");
    g_tv_nccalc_hits = 0;
    g_tv_jump_nccalc = 1;
    int j = setjmp(g_tv_jb);
    if (!j) SendMessageW(tv, WM_SETREDRAW, TRUE, 0);
    CHECK(j == 1 && g_tv_nccalc_hits == 1, "tv 4a: longjmp in update_scroll SetScrollInfo not hit (j=%d hits=%d)", j, (int)g_tv_nccalc_hits);

    /* Add 15 more items (total 30) and scroll down: if in_scroll stuck true, scroll range/pos won't update! */
    for (int i = 0; i < 15; i++) tv_add_item(tv, L"More");
    SendMessageW(tv, WM_VSCROLL, SB_LINEDOWN, 0);
    SCROLLINFO si = { sizeof(si), SIF_ALL };
    BOOL got = GetScrollInfo(tv, SB_VERT, &si);
    CHECK(got && si.nMax == 29 && si.nPos >= 1,
          "tv 4a: scroll stuck after update_scroll longjmp (got=%d nMax=%d nPos=%d)",
          (int)got, si.nMax, si.nPos);

    /* 4b: longjmp out of insert()'s SetScrollInfo_ fast path (line 787) */
    SendMessageW(tv, WM_SETREDRAW, FALSE, 0);
    SendMessageW(tv, TVM_DELETEITEM, 0, (LPARAM)TVI_ROOT);
    SendMessageW(tv, WM_SETREDRAW, TRUE, 0);   /* hides WS_VSCROLL, vis_count == 0 */
    g_tv_nccalc_hits = 0;
    g_tv_jump_nccalc = 1;
    j = setjmp(g_tv_jb);
    if (!j) {
        for (int i = 0; i < 20; i++) tv_add_item(tv, L"Fast");
    }
    CHECK(j == 1 && g_tv_nccalc_hits == 1, "tv 4b: longjmp in insert() SetScrollInfo not hit (j=%d hits=%d)", j, (int)g_tv_nccalc_hits);

    /* Add more items and force update_scroll: nMax must reflect total count */
    int cnt_before = (int)SendMessageW(tv, TVM_GETCOUNT, 0, 0);
    for (int i = 0; i < 15; i++) tv_add_item(tv, L"AfterFast");
    int cnt_after = (int)SendMessageW(tv, TVM_GETCOUNT, 0, 0);
    SendMessageW(tv, WM_VSCROLL, SB_LINEDOWN, 0);
    si.fMask = SIF_ALL;
    got = GetScrollInfo(tv, SB_VERT, &si);
    CHECK(got && si.nMax == cnt_after - 1 && cnt_after == cnt_before + 15 && si.nPos >= 1,
          "tv 4b: scroll stuck after insert() longjmp (got=%d nMax=%d expect=%d nPos=%d)",
          (int)got, si.nMax, cnt_after - 1, si.nPos);

    /* 4c: longjmp out of update_scroll via LPSTR_TEXTCALLBACK TVN_GETDISPINFO */
    SendMessageW(tv, WM_SETREDRAW, FALSE, 0);
    tv_add_item(tv, LPSTR_TEXTCALLBACKW);
    g_tv_jump_disp = 1;
    j = setjmp(g_tv_jb);
    if (!j) SendMessageW(tv, WM_SETREDRAW, TRUE, 0);
    CHECK(j == 2, "tv 4c: longjmp in TVN_GETDISPINFO not hit (j=%d)", j);

    for (int i = 0; i < 5; i++) tv_add_item(tv, L"PostDisp");
    int cnt_post = (int)SendMessageW(tv, TVM_GETCOUNT, 0, 0);
    si.fMask = SIF_ALL;
    got = GetScrollInfo(tv, SB_VERT, &si);
    CHECK(got && si.nMax == cnt_post - 1,
          "tv 4c: scroll stuck after TVN_GETDISPINFO longjmp (got=%d nMax=%d expect=%d)",
          (int)got, si.nMax, cnt_post - 1);

    /* 4d: longjmp out of TVM_DELETEITEM(TVI_ROOT) TVN_DELETEITEM (t->deleting flag) */
    SendMessageW(tv, TVM_DELETEITEM, 0, (LPARAM)TVI_ROOT);
    HTREEITEM h1 = tv_add_item(tv, L"One");
    HTREEITEM h2 = tv_add_item(tv, L"Two");
    HTREEITEM h3 = tv_add_item(tv, L"Three");
    SendMessageW(tv, TVM_SELECTITEM, TVGN_CARET, (LPARAM)h2);
    g_tv_jump_del = 1;
    j = setjmp(g_tv_jb);
    if (!j) SendMessageW(tv, TVM_DELETEITEM, 0, (LPARAM)TVI_ROOT);
    CHECK(j == 3, "tv 4d: longjmp in TVN_DELETEITEM not hit (j=%d)", j);

    /* Deleting the currently selected item (h1) must still move selection to h2 (proves t->deleting == false) */
    SendMessageW(tv, TVM_SELECTITEM, TVGN_CARET, (LPARAM)h1);
    SendMessageW(tv, TVM_DELETEITEM, 0, (LPARAM)h1);
    HTREEITEM cur_sel = (HTREEITEM)SendMessageW(tv, TVM_GETNEXTITEM, TVGN_CARET, 0);
    CHECK(cur_sel == h2,
          "tv 4d: selection did not move on delete (cur_sel=%p h2=%p -> t->deleting stuck!)",
          (void *)cur_sel, (void *)h2);

    /* Leaf node h3 whose TVN_DELETEITEM unwound must also have n->deleting reset (not stuck as zombie) */
    CHECK(SendMessageW(tv, TVM_DELETEITEM, 0, (LPARAM)TVI_ROOT) != 0, "tv 4d: follow-up delete-all failed");
    CHECK(SendMessageW(tv, TVM_GETCOUNT, 0, 0) == 0,
          "tv 4d: zombie leaf left after TVN_DELETEITEM unwind (count=%ld -> node::deleting stuck!)",
          (long)SendMessageW(tv, TVM_GETCOUNT, 0, 0));

    /* 4e: longjmp out of TVN_DELETEITEM on a child while parent->deleting == true */
    HTREEITEM hp = tv_add_item(tv, L"Parent");
    HTREEITEM hc = tv_add_child(tv, hp, L"Child");
    CHECK(hp && hc, "tv 4e: insert parent/child");
    g_tv_jump_del = 1;
    j = setjmp(g_tv_jb);
    if (!j) SendMessageW(tv, TVM_DELETEITEM, 0, (LPARAM)hp);
    CHECK(j == 3, "tv 4e: longjmp on child TVN_DELETEITEM not hit (j=%d)", j);

    /* Parent must still accept new children and full delete-all must reach count == 0 */
    HTREEITEM hc2 = tv_add_child(tv, hp, L"Child2");
    CHECK(hc2 != NULL, "tv 4e: insert under parent failed after unwind (parent->deleting stuck!)");
    CHECK(SendMessageW(tv, TVM_DELETEITEM, 0, (LPARAM)TVI_ROOT) != 0, "tv 4e: delete-all after parent/child unwind");
    CHECK(SendMessageW(tv, TVM_GETCOUNT, 0, 0) == 0,
          "tv 4e: zombie parent/child left after unwind (count=%ld)",
          (long)SendMessageW(tv, TVM_GETCOUNT, 0, 0));

    SetWindowLongPtrW(tv, GWLP_WNDPROC, (LONG_PTR)g_tv_orig_proc);
    DestroyWindow(par);
    UnregisterClassW(L"Se2TvParent", wc.hInstance);
}

int main(void)
{
    test_comctl32_subclass();
    test_copy_file();
    test_gdiplus_metafile();
    test_treeview_scroll();
    if (g_fails) {
        fprintf(stderr, "TEST_P2_SE2_REM_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_P2_SE2_REM_1440 OK\n");
    return 0;
}
