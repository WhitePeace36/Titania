/* Regression tests for Hunt-14 P5B common controls / RichEdit / ComDlg fixes:
 * H14K-5, H14K-6, H14K-7, H14K-8, H14K-19, H14K-20, H14K-21, H14K-22,
 * H14K-34..43, H14K-45, H14K-63..65. */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <commctrl.h>
#include <commdlg.h>
#include <objbase.h>
#include <oleauto.h>
#include <shlobj.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL (%d): " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

/* Cross-arch SEH wrapper (identical to callback_exceptions_1440.c) */
struct seh_node {
    volatile DWORD code;
};
#ifdef __x86_64__
int h14k_seh_call(void (*fn)(void *), void *arg, struct seh_node *n);
extern char h14k_seh_land[];
__asm__(
    ".text\n.globl h14k_seh_call\n.def h14k_seh_call; .scl 2; .type 32; .endef\n.seh_proc h14k_seh_call\nh14k_seh_call:\n"
    "\tsubq $56, %rsp\n\t.seh_stackalloc 56\n\t.seh_endprologue\n\t.seh_handler h14k_seh_handler, @except, @unwind\n"
    "\tmovq %r8, 32(%rsp)\n\tmovq %rcx, %rax\n\tmovq %rdx, %rcx\n\tcall *%rax\n\txorl %eax, %eax\n"
    ".globl h14k_seh_land\nh14k_seh_land:\n\taddq $56, %rsp\n\tretq\n.seh_endproc\n");
__attribute__((used)) EXCEPTION_DISPOSITION h14k_seh_handler(EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
{
    struct seh_node *n = *(struct seh_node **)((char *)frame + 32);
    if (r->ExceptionFlags & 0x66) return ExceptionContinueSearch;
    if (r->ExceptionCode != 0xE0001440u) return ExceptionContinueSearch;
    n->code = r->ExceptionCode;
    RtlUnwindEx(frame, h14k_seh_land, r, (void *)1, c, d->HistoryTable);
    return ExceptionContinueSearch;
}
#else
struct seh_frame { struct seh_frame *prev; void *handler; struct seh_node *n; jmp_buf jb; };
static EXCEPTION_DISPOSITION __cdecl h14k_seh_handler(EXCEPTION_RECORD *r, struct seh_frame *f, CONTEXT *c, void *d)
{
    (void)c; (void)d;
    if (r->ExceptionFlags & 6) return ExceptionContinueSearch;
    if (r->ExceptionCode != 0xE0001440u) return ExceptionContinueSearch;
    f->n->code = r->ExceptionCode;
    RtlUnwind(f, NULL, r, 0);
    longjmp(f->jb, 1);
}
static __attribute__((noinline)) int h14k_seh_call(void (*fn)(void *), void *arg, struct seh_node *n)
{
    volatile int caught = 0;
    volatile struct seh_frame f;
    f.prev = (struct seh_frame *)__readfsdword(0); f.handler = h14k_seh_handler; f.n = n;
    __writefsdword(0, (DWORD)&f);
    if (!setjmp(*(jmp_buf *)&f.jb)) fn(arg); else caught = 1;
    __writefsdword(0, (DWORD)f.prev);
    return caught;
}
#endif

static BYTE *g_rw_page = NULL;
static BYTE *g_noaccess = NULL;
static BYTE *g_nx_code = NULL;

static void init_guard_pages(void)
{
    g_rw_page = (BYTE *)VirtualAlloc(NULL, 0x2000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(g_rw_page != NULL, "VirtualAlloc guard pages failed");
    if (g_rw_page) {
        DWORD oldp = 0;
        g_noaccess = g_rw_page + 0x1000;
        CHECK(VirtualProtect(g_noaccess, 0x1000, PAGE_NOACCESS, &oldp), "VirtualProtect NOACCESS failed");
        g_nx_code = g_rw_page + 0x100;
        g_nx_code[0] = 0xC3; /* ret - non-executable PAGE_READWRITE */
    }
}

/* ---- H14K-5: ImageList_Duplicate aliases raw atlas_bmp / atlas_mask ---- */
static void test_h14k_5_imagelist_duplicate(void)
{
    HIMAGELIST il = ImageList_Create(16, 16, ILC_COLOR32 | ILC_MASK, 2, 1);
    CHECK(il != NULL, "H14K-5: ImageList_Create failed");
    if (!il) return;

    HDC sdc = GetDC(NULL);
    HBITMAP bmp = CreateCompatibleBitmap(sdc, 16, 16);
    HBITMAP msk = CreateBitmap(16, 16, 1, 1, NULL);
    ReleaseDC(NULL, sdc);
    CHECK(bmp && msk, "H14K-5: create test bitmaps");
    int idx = ImageList_Add(il, bmp, msk);
    CHECK(idx == 0, "H14K-5: ImageList_Add idx=%d", idx);
    DeleteObject(bmp);
    DeleteObject(msk);

    /* Force atlas creation on original */
    IMAGEINFO ii1;
    memset(&ii1, 0, sizeof(ii1));
    CHECK(ImageList_GetImageInfo(il, 0, &ii1), "H14K-5: GetImageInfo(il) failed");
    CHECK(ii1.hbmImage != NULL, "H14K-5: ii1.hbmImage NULL");

    HIMAGELIST dup = ImageList_Duplicate(il);
    CHECK(dup != NULL, "H14K-5: ImageList_Duplicate failed");
    if (dup) {
        IMAGEINFO ii2;
        memset(&ii2, 0, sizeof(ii2));
        CHECK(ImageList_GetImageInfo(dup, 0, &ii2), "H14K-5: GetImageInfo(dup) failed");
        CHECK(ii2.hbmImage != NULL && ii2.hbmImage != ii1.hbmImage,
              "H14K-5: dup aliased atlas_bmp (%p == %p)", (void *)ii2.hbmImage, (void *)ii1.hbmImage);
        if (ii1.hbmMask) {
            CHECK(ii2.hbmMask != NULL && ii2.hbmMask != ii1.hbmMask,
                  "H14K-5: dup aliased atlas_mask (%p == %p)", (void *)ii2.hbmMask, (void *)ii1.hbmMask);
        }
        ImageList_Destroy(il);
        il = NULL;
        BITMAP bm;
        memset(&bm, 0, sizeof(bm));
        CHECK(GetObjectW(ii2.hbmImage, sizeof(bm), &bm) > 0,
              "H14K-5: dup hbmImage became invalid after destroying original");
        ImageList_Destroy(dup);
    }
    if (il) ImageList_Destroy(il);
}

/* ---- H14K-19: pager_a2w decodes ANSI as UTF-8 instead of CP_ACP ---- */
static void test_h14k_19_pager_acp(void)
{
    if (GetACP() != 1252) return;
    HWND host = CreateWindowExW(0, L"Static", L"H14K19", WS_OVERLAPPEDWINDOW,
                                0, 0, 300, 120, NULL, NULL, NULL, NULL);
    CHECK(host != NULL, "H14K-19: host window failed");
    if (!host) return;
    HWND rb = CreateWindowExW(0, L"ReBarWindow32", L"", WS_CHILD | WS_VISIBLE,
                              0, 0, 280, 40, host, (HMENU)101, NULL, NULL);
    CHECK(rb != NULL, "H14K-19: ReBarWindow32 failed");
    if (rb) {
        char txtA[8] = { 'c', 'a', 'f', (char)0xE9, 0 }; /* "café" in CP1252 */
        REBARBANDINFOA biA;
        memset(&biA, 0, sizeof(biA));
        biA.cbSize = sizeof(biA);
        biA.fMask = RBBIM_TEXT | RBBIM_SIZE;
        biA.lpText = txtA;
        biA.cx = 100;
        LRESULT ins = SendMessageA(rb, RB_INSERTBANDA, (WPARAM)-1, (LPARAM)&biA);
        CHECK(ins != 0, "H14K-19: RB_INSERTBANDA failed");

        WCHAR bufW[32] = {0};
        REBARBANDINFOW biW;
        memset(&biW, 0, sizeof(biW));
        biW.cbSize = sizeof(biW);
        biW.fMask = RBBIM_TEXT;
        biW.lpText = bufW;
        biW.cch = 32;
        LRESULT got = SendMessageW(rb, RB_GETBANDINFOW, 0, (LPARAM)&biW);
        CHECK(got != 0, "H14K-19: RB_GETBANDINFOW failed");
        CHECK(bufW[0] == L'c' && bufW[1] == L'a' && bufW[2] == L'f' && bufW[3] == 0x00E9 && bufW[4] == 0,
              "H14K-19: ReBar ANSI band corrupted: [0]=%#x [3]=%#x", bufW[0], bufW[3]);
    }
    DestroyWindow(host);
}

/* ---- H14K-22 & H14K-37: comctl32 NX callbacks & unprobed pointers ---- */
typedef struct {
    DWORD cbSize, fMask;
    HWND hwnd;
    int dx, dy;
    const RECT *lprcScroll, *lprcClip;
    HRGN hrgnUpdate;
    RECT *lprcUpdate;
    UINT fuScroll, uMaxScrollTime;
    int cxMinScroll, cyMinScroll;
    int (WINAPI *pfnScrollProc)(HWND, int, int, const RECT *, const RECT *, HRGN, RECT *, UINT);
} H14K_SMOOTHSCROLL;

static LRESULT CALLBACK dummy_subclass(HWND h, UINT m, WPARAM w, LPARAM l, UINT_PTR id, DWORD_PTR r)
{
    (void)id; (void)r;
    return DefSubclassProc(h, m, w, l);
}

static void test_h14k_22_37_comctl32(void)
{
    HMODULE cc = LoadLibraryW(L"comctl32.dll");
    CHECK(cc != NULL, "H14K-22: LoadLibrary comctl32 failed");
    if (!cc) return;
    HWND w = CreateWindowExW(0, L"Static", L"H14K22", WS_OVERLAPPEDWINDOW,
                             0, 0, 200, 100, NULL, NULL, NULL, NULL);
    CHECK(w != NULL, "H14K-22: host window failed");
    if (!w) return;

    /* H14K-22: SmoothScrollWindow NX scrollfun */
    typedef BOOL (WINAPI *ssw_t)(const H14K_SMOOTHSCROLL *);
    ssw_t pSSW = (ssw_t)(void *)GetProcAddress(cc, (LPCSTR)(ULONG_PTR)382);
    if (pSSW) {
        H14K_SMOOTHSCROLL ss;
        memset(&ss, 0, sizeof(ss));
        ss.cbSize = sizeof(ss);
        ss.fMask = 1; /* SSW_EX_SCROLLPROC */
        ss.hwnd = w;
        ss.pfnScrollProc = (int (WINAPI *)(HWND, int, int, const RECT *, const RECT *, HRGN, RECT *, UINT))(void *)g_nx_code;
        CHECK(!pSSW(&ss), "H14K-22: SmoothScrollWindow accepted NX scrollfun");
    }

    /* H14K-22: SetWindowSubclass NX proc */
    CHECK(!SetWindowSubclass(w, (SUBCLASSPROC)(void *)g_nx_code, 1, 0),
          "H14K-22: SetWindowSubclass accepted NX proc");

    /* H14K-37: GetWindowSubclass unprobed ref */
    CHECK(SetWindowSubclass(w, dummy_subclass, 77, 0x1234), "H14K-37: SetWindowSubclass valid failed");
    CHECK(!GetWindowSubclass(w, dummy_subclass, 77, (DWORD_PTR *)(void *)g_noaccess),
          "H14K-37: GetWindowSubclass accepted noaccess ref");
    RemoveWindowSubclass(w, dummy_subclass, 77);

    /* H14K-37: GetEffectiveClientRect unprobed lpInfo */
    RECT rc = {0};
    GetEffectiveClientRect(w, &rc, (const int *)(void *)g_noaccess);

    /* H14K-37: ShowHideMenuCtl unprobed lpInfo */
    HMENU hm = CreateMenu();
    AppendMenuW(hm, MF_STRING, 10, L"Item");
    SetMenu(w, hm);
    CHECK(!ShowHideMenuCtl(w, 10, (int *)(void *)g_noaccess),
          "H14K-37: ShowHideMenuCtl accepted noaccess lpInfo");

    /* H14K-37: MenuHelp unprobed lpwIDs */
    HWND sb = CreateWindowExW(0, L"msctls_statusbar32", L"", WS_CHILD | WS_VISIBLE,
                              0, 0, 200, 20, w, (HMENU)201, NULL, NULL);
    if (sb) {
        MenuHelp(WM_MENUSELECT, MAKEWPARAM(10, 0), (LPARAM)hm, hm, NULL, sb, (UINT *)(void *)g_noaccess);
    }

    /* H14K-37: ImageList_LoadImageA 1-byte before PAGE_NOACCESS */
    char *edge_a = (char *)(g_noaccess - 1);
    *edge_a = 'X'; /* no NUL before guard page */
    CHECK(ImageList_LoadImageA(NULL, edge_a, 16, 1, CLR_NONE, IMAGE_BITMAP, 0) == NULL,
          "H14K-37: ImageList_LoadImageA edge failed");

    DestroyWindow(w);
}

/* ---- H14K-7, H14K-8, H14K-42: toolbar ---- */
static int g_tb_mode = 0; /* 1=corrupt save pData, 2=loop restore, 3=widen cbData on Titania buf */
static int g_tb_restore_calls = 0;
static LRESULT CALLBACK tb_host_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_NOTIFY) {
        NMHDR *nm = (NMHDR *)lp;
        if (nm && nm->code == TBN_SAVE && g_tb_mode == 1) {
            NMTBSAVE *ns = (NMTBSAVE *)lp;
            if (ns->iItem == 0) {
                ns->pData = (DWORD *)(void *)g_noaccess;
                ns->pCurrent = (DWORD *)(void *)g_noaccess;
                ns->cbData = 16;
            }
            return 0;
        }
        if (nm && nm->code == TBN_SAVE && g_tb_mode == 3) {
            NMTBSAVE *ns = (NMTBSAVE *)lp;
            if (ns->iItem == 0) {
                ns->cbData = 0x10000; /* widen cbData while keeping Titania's orig_buf */
            }
            return 0;
        }
        if (nm && nm->code == TBN_RESTORE && g_tb_mode == 2) {
            NMTBRESTORE *nr = (NMTBRESTORE *)lp;
            g_tb_restore_calls++;
            if (nr->iItem == -1) {
                nr->cButtons = 100000;
            } else {
                nr->pCurrent = nr->pData; /* try to force infinite/huge push_back */
            }
            return 0;
        }
    }
    return DefWindowProcW(h, m, wp, lp);
}

static void test_h14k_7_8_42_toolbar(void)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = tb_host_proc;
    wc.lpszClassName = L"H14KTbHost";
    RegisterClassW(&wc);

    HWND host = CreateWindowExW(0, L"H14KTbHost", L"TB", WS_OVERLAPPEDWINDOW,
                                0, 0, 300, 120, NULL, NULL, NULL, NULL);
    CHECK(host != NULL, "H14K-7: host window failed");
    if (!host) return;
    HWND tb = CreateWindowExW(0, L"ToolbarWindow32", L"", WS_CHILD | WS_VISIBLE,
                              0, 0, 280, 40, host, (HMENU)301, NULL, NULL);
    CHECK(tb != NULL, "H14K-7: toolbar failed");
    if (!tb) { DestroyWindow(host); return; }

    /* H14K-8: overflow struct_size & unprobed src & unprobed iString */
    SendMessageW(tb, TB_BUTTONSTRUCTSIZE, (WPARAM)0x80000000u, 0);
    TBBUTTON bvalid;
    memset(&bvalid, 0, sizeof(bvalid));
    bvalid.idCommand = 10;
    bvalid.fsState = TBSTATE_ENABLED;
    CHECK(!SendMessageW(tb, TB_ADDBUTTONSW, 2, (LPARAM)&bvalid),
          "H14K-8: TB_ADDBUTTONSW accepted overflow struct_size");

    SendMessageW(tb, TB_BUTTONSTRUCTSIZE, sizeof(TBBUTTON), 0);
    CHECK(!SendMessageW(tb, TB_ADDBUTTONSW, 1, (LPARAM)g_noaccess),
          "H14K-8: TB_ADDBUTTONSW accepted noaccess src");

    TBBUTTON bad_str = bvalid;
    bad_str.iString = (INT_PTR)g_noaccess;
    SendMessageW(tb, TB_ADDBUTTONSW, 1, (LPARAM)&bad_str); /* must not crash */
    SendMessageW(tb, TB_DELETEBUTTON, 0, 0);

    TBBUTTON btns[2];
    memset(btns, 0, sizeof(btns));
    btns[0].idCommand = 100; btns[0].fsState = TBSTATE_ENABLED;
    btns[1].idCommand = 101; btns[1].fsState = TBSTATE_ENABLED;
    CHECK(SendMessageW(tb, TB_ADDBUTTONSW, 2, (LPARAM)btns) != 0, "H14K-7: add 2 buttons failed");

    /* H14K-42: unprobed TB_GETBUTTON, TB_GETBUTTONINFOW, TB_SETBUTTONINFOW, TB_ADDSTRINGW */
    CHECK(!SendMessageW(tb, TB_GETBUTTON, 0, (LPARAM)g_noaccess),
          "H14K-42: TB_GETBUTTON accepted noaccess");
    CHECK(SendMessageW(tb, TB_GETBUTTONINFOW, 100, (LPARAM)g_noaccess) == -1,
          "H14K-42: TB_GETBUTTONINFOW accepted noaccess");
    CHECK(!SendMessageW(tb, TB_SETBUTTONINFOW, 100, (LPARAM)g_noaccess),
          "H14K-42: TB_SETBUTTONINFOW accepted noaccess");
    CHECK(SendMessageW(tb, TB_ADDSTRINGW, 0, (LPARAM)g_noaccess) == -1,
          "H14K-42: TB_ADDSTRINGW accepted noaccess");

    /* H14K-42: TB_GETSTRINGA(lp==NULL) returns ACP byte length, not UTF-16 length */
    WCHAR surr[4] = { 0xD83D, 0xDE00, 0, 0 }; /* 2 WCHARs -> 1 byte '?' in CP1252, 4 bytes in UTF-8 */
    LRESULT sidx = SendMessageW(tb, TB_ADDSTRINGW, 0, (LPARAM)surr);
    CHECK(sidx >= 0, "H14K-42: TB_ADDSTRINGW surrogate failed");
    if (sidx >= 0) {
        LRESULT alen = SendMessageA(tb, TB_GETSTRINGA, MAKEWPARAM(0, sidx), 0);
        int expected = WideCharToMultiByte(CP_ACP, 0, surr, 2, NULL, 0, NULL, NULL);
        CHECK(alen == expected, "H14K-42: TB_GETSTRINGA(NULL) len=%ld expected=%d", (long)alen, expected);
    }

    /* H14K-7: TB_SAVERESTOREW guest-mutated ns->pData / ns->pCurrent */
    TBSAVEPARAMSW sp;
    sp.hkr = HKEY_CURRENT_USER;
    sp.pszSubKey = L"Software\\TitaniaTestH14K7";
    sp.pszValueName = L"TbSave";

    g_tb_mode = 1;
    CHECK(!SendMessageW(tb, TB_SAVERESTOREW, TRUE, (LPARAM)&sp),
          "H14K-7: TB_SAVERESTOREW should fail when TBN_SAVE mutates pData to noaccess");

    /* R1-3: TBN_SAVE keeping Titania's orig_buf but widening cbData > orig_cb */
    g_tb_mode = 3;
    CHECK(!SendMessageW(tb, TB_SAVERESTOREW, TRUE, (LPARAM)&sp),
          "H14K-7 R1-3: TB_SAVERESTOREW should fail when TBN_SAVE widens cbData on orig_buf");

    /* Save cleanly, then test H14K-7 restore monotonic/cap */
    g_tb_mode = 0;
    CHECK(SendMessageW(tb, TB_SAVERESTOREW, TRUE, (LPARAM)&sp) != 0,
          "H14K-7: clean TB_SAVERESTOREW save failed");
    g_tb_mode = 2;
    g_tb_restore_calls = 0;
    SendMessageW(tb, TB_SAVERESTOREW, FALSE, (LPARAM)&sp);
    LRESULT cnt = SendMessageW(tb, TB_BUTTONCOUNT, 0, 0);
    CHECK(cnt <= 4, "H14K-7: restore did not enforce monotonic progress (cnt=%ld calls=%d)",
          (long)cnt, g_tb_restore_calls);
    RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\TitaniaTestH14K7");

    /* H14K-42: CreateMappedBitmap with noaccess map */
    CreateMappedBitmap(NULL, 1, 0, (LPCOLORMAP)(void *)g_noaccess, 4);

    DestroyWindow(host);
}

/* ---- H14K-43: treeview TVITEM vs TVITEMEX OOB & unprobed & dead check ---- */
static LRESULT CALLBACK tv_host_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_NOTIFY) {
        NMHDR *nm = (NMHDR *)lp;
        if (nm && (nm->code == TVN_GETDISPINFOW || nm->code == TVN_GETDISPINFOA)) {
            NMTVDISPINFOW *di = (NMTVDISPINFOW *)lp;
            if (di->item.mask & TVIF_TEXT) di->item.pszText = (LPWSTR)(void *)g_noaccess;
            return 0;
        }
    }
    return DefWindowProcW(h, m, wp, lp);
}
static void test_h14k_43_treeview(void)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = tv_host_proc;
    wc.lpszClassName = L"H14KTvHost";
    RegisterClassW(&wc);
    HWND host = CreateWindowExW(0, L"H14KTvHost", L"H14K43", WS_OVERLAPPEDWINDOW,
                                0, 0, 300, 200, NULL, NULL, NULL, NULL);
    CHECK(host != NULL, "H14K-43: host failed");
    if (!host) return;
    HWND tv = CreateWindowExW(0, L"SysTreeView32", L"", WS_CHILD | WS_VISIBLE,
                              0, 0, 280, 180, host, (HMENU)401, NULL, NULL);
    CHECK(tv != NULL, "H14K-43: treeview failed");
    if (!tv) { DestroyWindow(host); return; }

    /* Unprobed pointers */
    CHECK(SendMessageW(tv, TVM_INSERTITEMW, 0, (LPARAM)g_noaccess) == 0,
          "H14K-43: TVM_INSERTITEMW accepted noaccess");
    CHECK(!SendMessageW(tv, TVM_GETITEMRECT, FALSE, (LPARAM)g_noaccess),
          "H14K-43: TVM_GETITEMRECT accepted noaccess");
    CHECK(SendMessageW(tv, TVM_HITTEST, 0, (LPARAM)g_noaccess) == 0,
          "H14K-43: TVM_HITTEST accepted noaccess");

    TVINSERTSTRUCTW tvis;
    memset(&tvis, 0, sizeof(tvis));
    tvis.hParent = TVI_ROOT;
    tvis.hInsertAfter = TVI_LAST;
    tvis.item.mask = TVIF_TEXT;
    tvis.item.pszText = (LPWSTR)L"Node1";
    HTREEITEM item = (HTREEITEM)SendMessageW(tv, TVM_INSERTITEMW, 0, (LPARAM)&tvis);
    CHECK(item != NULL, "H14K-43: insert item failed");

    /* Place a plain TVITEMW (NOT TVITEMEXW!) at exact end of RW page before PAGE_NOACCESS */
    TVITEMW *edge_it = (TVITEMW *)(g_noaccess - sizeof(TVITEMW));
    memset(edge_it, 0, sizeof(TVITEMW));
    edge_it->mask = TVIF_HANDLE | TVIF_TEXT | TVIF_INTEGRAL | TVIF_STATEEX | TVIF_EXPANDEDIMAGE;
    edge_it->hItem = item;
    edge_it->pszText = (LPWSTR)L"Node1b";
    SendMessageW(tv, TVM_SETITEMW, 0, (LPARAM)edge_it); /* must not OOB read past TVITEMW */

    WCHAR outbuf[32] = {0};
    edge_it->pszText = outbuf;
    edge_it->cchTextMax = 32;
    SendMessageW(tv, TVM_GETITEMW, 0, (LPARAM)edge_it); /* must not OOB write past TVITEMW */

    /* Unprobed pszText in TVM_SETITEMW / TVM_GETITEMW */
    TVITEMW bad_txt;
    memset(&bad_txt, 0, sizeof(bad_txt));
    bad_txt.mask = TVIF_HANDLE | TVIF_TEXT;
    bad_txt.hItem = item;
    bad_txt.pszText = (LPWSTR)(void *)g_noaccess;
    bad_txt.cchTextMax = 32;
    SendMessageW(tv, TVM_SETITEMW, 0, (LPARAM)&bad_txt);
    SendMessageW(tv, TVM_GETITEMW, 0, (LPARAM)&bad_txt);

    /* R1-4: TVN_GETDISPINFO setting pszText = g_noaccess must not crash */
    TVINSERTSTRUCTW cbtvis;
    memset(&cbtvis, 0, sizeof(cbtvis));
    cbtvis.hParent = TVI_ROOT;
    cbtvis.hInsertAfter = TVI_LAST;
    cbtvis.item.mask = TVIF_TEXT;
    cbtvis.item.pszText = LPSTR_TEXTCALLBACKW;
    HTREEITEM cbitem = (HTREEITEM)SendMessageW(tv, TVM_INSERTITEMW, 0, (LPARAM)&cbtvis);
    CHECK(cbitem != NULL, "H14K-43 R1-4: insert callback item failed");
    if (cbitem) {
        TVITEMW gi;
        memset(&gi, 0, sizeof(gi));
        gi.mask = TVIF_HANDLE | TVIF_TEXT;
        gi.hItem = cbitem;
        gi.pszText = outbuf;
        gi.cchTextMax = 32;
        CHECK(SendMessageW(tv, TVM_GETITEMW, 0, (LPARAM)&gi) != 0, "H14K-43 R1-4: TVM_GETITEMW callback failed");
    }

    DestroyWindow(host);
}

/* ---- H14K-45: controls.cpp LB_GETTEXT & GetUpdateRect ---- */
static void test_h14k_45_controls(void)
{
    HWND host = CreateWindowExW(0, L"Static", L"H14K45", WS_OVERLAPPEDWINDOW,
                                0, 0, 200, 150, NULL, NULL, NULL, NULL);
    CHECK(host != NULL, "H14K-45: host failed");
    if (!host) return;
    HWND lb = CreateWindowExW(0, L"ListBox", L"", WS_CHILD | WS_VISIBLE | LBS_HASSTRINGS,
                              0, 0, 180, 120, host, (HMENU)501, NULL, NULL);
    CHECK(lb != NULL, "H14K-45: listbox failed");
    if (lb) {
        SendMessageW(lb, LB_ADDSTRING, 0, (LPARAM)L"Alpha");
        SendMessageW(lb, LB_GETTEXT, 0, (LPARAM)g_noaccess); /* must not crash */
    }
    InvalidateRect(host, NULL, FALSE);
    CHECK(!GetUpdateRect(host, (RECT *)(void *)g_noaccess, FALSE),
          "H14K-45: GetUpdateRect accepted noaccess RECT");
    DestroyWindow(host);
}

/* ---- H14K-6, H14K-20, H14K-39, H14K-40, H14K-65: richedit ---- */
#ifdef __x86_64__
#define RE_TC WINAPI
#else
#define RE_TC __thiscall
#endif

typedef struct H14K_TextHost H14K_TextHost;
typedef struct {
    HRESULT (WINAPI *QI)(H14K_TextHost *, const IID *, void **);
    ULONG (WINAPI *AddRef)(H14K_TextHost *);
    ULONG (WINAPI *Release)(H14K_TextHost *);
    HDC (RE_TC *TxGetDC)(H14K_TextHost *);
    INT (RE_TC *TxReleaseDC)(H14K_TextHost *, HDC);
    BOOL (RE_TC *TxShowScrollBar)(H14K_TextHost *, INT, BOOL);
    BOOL (RE_TC *TxEnableScrollBar)(H14K_TextHost *, INT, INT);
    BOOL (RE_TC *TxSetScrollRange)(H14K_TextHost *, INT, LONG, INT, BOOL);
    BOOL (RE_TC *TxSetScrollPos)(H14K_TextHost *, INT, INT, BOOL);
    void (RE_TC *TxInvalidateRect)(H14K_TextHost *, const RECT *, BOOL);
    void (RE_TC *TxViewChange)(H14K_TextHost *, BOOL);
    BOOL (RE_TC *TxCreateCaret)(H14K_TextHost *, HBITMAP, INT, INT);
    BOOL (RE_TC *TxShowCaret)(H14K_TextHost *, BOOL);
    BOOL (RE_TC *TxSetCaretPos)(H14K_TextHost *, INT, INT);
    BOOL (RE_TC *TxSetTimer)(H14K_TextHost *, UINT, UINT);
    void (RE_TC *TxKillTimer)(H14K_TextHost *, UINT);
    void (RE_TC *TxScrollWindowEx)(H14K_TextHost *, INT, INT, const RECT *, const RECT *, HRGN, RECT *, UINT);
    void (RE_TC *TxSetCapture)(H14K_TextHost *, BOOL);
    void (RE_TC *TxSetFocus)(H14K_TextHost *);
    void (RE_TC *TxSetCursor)(H14K_TextHost *, HCURSOR, BOOL);
    BOOL (RE_TC *TxScreenToClient)(H14K_TextHost *, POINT *);
    BOOL (RE_TC *TxClientToScreen)(H14K_TextHost *, POINT *);
    HRESULT (RE_TC *TxActivate)(H14K_TextHost *, LONG *);
    HRESULT (RE_TC *TxDeactivate)(H14K_TextHost *, LONG);
    HRESULT (RE_TC *TxGetClientRect)(H14K_TextHost *, RECT *);
    HRESULT (RE_TC *TxGetViewInset)(H14K_TextHost *, RECT *);
    HRESULT (RE_TC *TxGetCharFormat)(H14K_TextHost *, const void **);
    HRESULT (RE_TC *TxGetParaFormat)(H14K_TextHost *, const void **);
    COLORREF (RE_TC *TxGetSysColor)(H14K_TextHost *, int);
    HRESULT (RE_TC *TxGetBackStyle)(H14K_TextHost *, int *);
    HRESULT (RE_TC *TxGetMaxLength)(H14K_TextHost *, DWORD *);
    HRESULT (RE_TC *TxGetScrollBars)(H14K_TextHost *, DWORD *);
    HRESULT (RE_TC *TxGetPasswordChar)(H14K_TextHost *, WCHAR *);
    HRESULT (RE_TC *TxGetAcceleratorPos)(H14K_TextHost *, LONG *);
    HRESULT (RE_TC *TxGetExtent)(H14K_TextHost *, SIZEL *);
    HRESULT (RE_TC *OnTxCharFormatChange)(H14K_TextHost *, const void *);
    HRESULT (RE_TC *OnTxParaFormatChange)(H14K_TextHost *, const void *);
    HRESULT (RE_TC *TxGetPropertyBits)(H14K_TextHost *, DWORD, DWORD *);
    HRESULT (RE_TC *TxNotify)(H14K_TextHost *, DWORD, void *);
    HANDLE (RE_TC *TxImmGetContext)(H14K_TextHost *);
    void (RE_TC *TxImmReleaseContext)(H14K_TextHost *, HANDLE);
    HRESULT (RE_TC *TxGetSelectionBarWidth)(H14K_TextHost *, LONG *);
} H14K_TextHostVtbl;

struct H14K_TextHost {
    const H14K_TextHostVtbl *lpVtbl;
    RECT rc;
    int raise_on_notify;
};

static HRESULT WINAPI h14_th_qi(H14K_TextHost *s, const IID *i, void **o) { (void)s;(void)i; *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI h14_th_ar(H14K_TextHost *s) { (void)s; return 1; }
static ULONG WINAPI h14_th_rl(H14K_TextHost *s) { (void)s; return 1; }
static HDC RE_TC h14_th_gdc(H14K_TextHost *s) { (void)s; return NULL; }
static INT RE_TC h14_th_rdc(H14K_TextHost *s, HDC d) { (void)s;(void)d; return 1; }
static BOOL RE_TC h14_th_ssb(H14K_TextHost *s, INT a, BOOL b) { (void)s;(void)a;(void)b; return TRUE; }
static BOOL RE_TC h14_th_esb(H14K_TextHost *s, INT a, INT b) { (void)s;(void)a;(void)b; return TRUE; }
static BOOL RE_TC h14_th_ssr(H14K_TextHost *s, INT a, LONG b, INT c, BOOL d) { (void)s;(void)a;(void)b;(void)c;(void)d; return TRUE; }
static BOOL RE_TC h14_th_ssp(H14K_TextHost *s, INT a, INT b, BOOL c) { (void)s;(void)a;(void)b;(void)c; return TRUE; }
static void RE_TC h14_th_inv(H14K_TextHost *s, const RECT *r, BOOL b) { (void)s;(void)r;(void)b; }
static void RE_TC h14_th_vc(H14K_TextHost *s, BOOL b) { (void)s;(void)b; }
static BOOL RE_TC h14_th_cc(H14K_TextHost *s, HBITMAP h, INT a, INT b) { (void)s;(void)h;(void)a;(void)b; return TRUE; }
static BOOL RE_TC h14_th_sc(H14K_TextHost *s, BOOL b) { (void)s;(void)b; return TRUE; }
static BOOL RE_TC h14_th_scp(H14K_TextHost *s, INT a, INT b) { (void)s;(void)a;(void)b; return TRUE; }
static BOOL RE_TC h14_th_st(H14K_TextHost *s, UINT a, UINT b) { (void)s;(void)a;(void)b; return TRUE; }
static void RE_TC h14_th_kt(H14K_TextHost *s, UINT a) { (void)s;(void)a; }
static void RE_TC h14_th_scr(H14K_TextHost *s, INT a, INT b, const RECT *c, const RECT *d, HRGN e, RECT *f, UINT g) { (void)s;(void)a;(void)b;(void)c;(void)d;(void)e;(void)f;(void)g; }
static void RE_TC h14_th_cap(H14K_TextHost *s, BOOL b) { (void)s;(void)b; }
static void RE_TC h14_th_foc(H14K_TextHost *s) { (void)s; }
static void RE_TC h14_th_cur(H14K_TextHost *s, HCURSOR c, BOOL b) { (void)s;(void)c;(void)b; }
static BOOL RE_TC h14_th_s2c(H14K_TextHost *s, POINT *p) { (void)s;(void)p; return TRUE; }
static BOOL RE_TC h14_th_c2s(H14K_TextHost *s, POINT *p) { (void)s;(void)p; return TRUE; }
static HRESULT RE_TC h14_th_act(H14K_TextHost *s, LONG *o) { (void)s; if (o) *o = 0; return S_OK; }
static HRESULT RE_TC h14_th_deact(H14K_TextHost *s, LONG n) { (void)s;(void)n; return S_OK; }
static HRESULT RE_TC h14_th_gcr(H14K_TextHost *s, RECT *r) { *r = s->rc; return S_OK; }
static HRESULT RE_TC h14_th_gvi(H14K_TextHost *s, RECT *r) { (void)s; memset(r, 0, sizeof *r); return S_OK; }
static HRESULT RE_TC h14_th_gcf(H14K_TextHost *s, const void **p) { (void)s; *p = NULL; return E_NOTIMPL; }
static HRESULT RE_TC h14_th_gpf(H14K_TextHost *s, const void **p) { (void)s; *p = NULL; return E_NOTIMPL; }
static COLORREF RE_TC h14_th_gsc(H14K_TextHost *s, int i) { (void)s; return GetSysColor(i); }
static HRESULT RE_TC h14_th_gbs(H14K_TextHost *s, int *p) { (void)s; *p = 1; return S_OK; }
static HRESULT RE_TC h14_th_gml(H14K_TextHost *s, DWORD *p) { (void)s; *p = 32767; return S_OK; }
static HRESULT RE_TC h14_th_gsb(H14K_TextHost *s, DWORD *p) { (void)s; *p = 0; return S_OK; }
static HRESULT RE_TC h14_th_gpw(H14K_TextHost *s, WCHAR *p) { (void)s; *p = 0; return S_FALSE; }
static HRESULT RE_TC h14_th_gap(H14K_TextHost *s, LONG *p) { (void)s; *p = -1; return S_OK; }
static HRESULT RE_TC h14_th_gex(H14K_TextHost *s, SIZEL *p) { (void)s; p->cx = 2000; p->cy = 1000; return S_OK; }
static HRESULT RE_TC h14_th_ocf(H14K_TextHost *s, const void *p) { (void)s;(void)p; return S_OK; }
static HRESULT RE_TC h14_th_opf(H14K_TextHost *s, const void *p) { (void)s;(void)p; return S_OK; }
static HRESULT RE_TC h14_th_gpb(H14K_TextHost *s, DWORD m, DWORD *b) { (void)s; *b = m & 3u; return S_OK; }
static HRESULT RE_TC h14_th_not(H14K_TextHost *s, DWORD n, void *p)
{
    (void)p;
    if (s->raise_on_notify && n == 0x0300 /* EN_CHANGE */) {
        s->raise_on_notify = 0;
        RaiseException(0xE0001440u, 0, 0, NULL);
    }
    return S_OK;
}
static HANDLE RE_TC h14_th_imm(H14K_TextHost *s) { (void)s; return NULL; }
static void RE_TC h14_th_imr(H14K_TextHost *s, HANDLE h) { (void)s;(void)h; }
static HRESULT RE_TC h14_th_sbw(H14K_TextHost *s, LONG *w) { (void)s; *w = 0; return S_OK; }

static const H14K_TextHostVtbl g_h14_th_vtbl = {
    h14_th_qi, h14_th_ar, h14_th_rl, h14_th_gdc, h14_th_rdc, h14_th_ssb, h14_th_esb, h14_th_ssr, h14_th_ssp,
    h14_th_inv, h14_th_vc, h14_th_cc, h14_th_sc, h14_th_scp, h14_th_st, h14_th_kt, h14_th_scr, h14_th_cap,
    h14_th_foc, h14_th_cur, h14_th_s2c, h14_th_c2s, h14_th_act, h14_th_deact, h14_th_gcr, h14_th_gvi,
    h14_th_gcf, h14_th_gpf, h14_th_gsc, h14_th_gbs, h14_th_gml, h14_th_gsb, h14_th_gpw, h14_th_gap,
    h14_th_gex, h14_th_ocf, h14_th_opf, h14_th_gpb, h14_th_not, h14_th_imm, h14_th_imr, h14_th_sbw
};

typedef struct H14K_TS H14K_TS;
typedef struct {
    HRESULT (WINAPI *QI)(H14K_TS *, const IID *, void **);
    ULONG (WINAPI *AddRef)(H14K_TS *);
    ULONG (WINAPI *Release)(H14K_TS *);
    HRESULT (RE_TC *TxSendMessage)(H14K_TS *, UINT, WPARAM, LPARAM, LRESULT *);
    HRESULT (RE_TC *TxDraw)(H14K_TS *, DWORD, LONG, void *, void *, HDC, HDC, const RECT *, const RECT *, RECT *, BOOL (WINAPI *)(DWORD), DWORD, LONG);
    HRESULT (RE_TC *TxGetHScroll)(H14K_TS *, LONG *, LONG *, LONG *, LONG *, BOOL *);
    HRESULT (RE_TC *TxGetVScroll)(H14K_TS *, LONG *, LONG *, LONG *, LONG *, BOOL *);
    HRESULT (RE_TC *OnTxSetCursor)(H14K_TS *, DWORD, LONG, void *, void *, HDC, HDC, const RECT *, INT, INT);
    HRESULT (RE_TC *TxQueryHitPoint)(H14K_TS *, DWORD, LONG, void *, void *, HDC, HDC, const RECT *, INT, INT, DWORD *);
    HRESULT (RE_TC *OnTxInPlaceActivate)(H14K_TS *, const RECT *);
    HRESULT (RE_TC *OnTxInPlaceDeactivate)(H14K_TS *);
    HRESULT (RE_TC *OnTxUIActivate)(H14K_TS *);
    HRESULT (RE_TC *OnTxUIDeactivate)(H14K_TS *);
    HRESULT (RE_TC *TxGetText)(H14K_TS *, BSTR *);
    HRESULT (RE_TC *TxSetText)(H14K_TS *, LPCWSTR);
    HRESULT (RE_TC *TxGetCurTargetX)(H14K_TS *, LONG *);
    HRESULT (RE_TC *TxGetBaseLinePos)(H14K_TS *, LONG *);
    HRESULT (RE_TC *TxGetNaturalSize)(H14K_TS *, DWORD, HDC, HDC, void *, DWORD, const SIZEL *, LONG *, LONG *);
    HRESULT (RE_TC *TxGetDropTarget)(H14K_TS *, void **);
    HRESULT (RE_TC *OnTxPropertyBitsChange)(H14K_TS *, DWORD, DWORD);
    HRESULT (RE_TC *TxGetCachedSize)(H14K_TS *, DWORD *, DWORD *);
} H14K_TSVtbl;
struct H14K_TS { const H14K_TSVtbl *lpVtbl; };

typedef struct H14K_REOle H14K_REOle;
typedef struct {
    HRESULT (WINAPI *QI)(H14K_REOle *, const IID *, void **);
    ULONG (WINAPI *AddRef)(H14K_REOle *);
    ULONG (WINAPI *Release)(H14K_REOle *);
    void *m[15];
    HRESULT (WINAPI *ImportDataObject)(H14K_REOle *, void *, WORD, HANDLE);
} H14K_REOleVtbl;
struct H14K_REOle { const H14K_REOleVtbl *lpVtbl; };

/* Release tracker for H14K-6 STGMEDIUM pUnkForRelease */
typedef struct {
    const IUnknownVtbl *lpVtbl;
    volatile LONG refs;
    HGLOBAL hglob;
} TrackUnk;
static HRESULT WINAPI tu_qi(IUnknown *u, REFIID r, void **o) { (void)u;(void)r; *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI tu_ar(IUnknown *u) { return (ULONG)InterlockedIncrement(&((TrackUnk *)u)->refs); }
static ULONG WINAPI tu_rl(IUnknown *u)
{
    TrackUnk *t = (TrackUnk *)u;
    LONG r = InterlockedDecrement(&t->refs);
    if (r == 0 && t->hglob) { GlobalFree(t->hglob); t->hglob = NULL; }
    return (ULONG)r;
}
static const IUnknownVtbl g_tu_vtbl = { tu_qi, tu_ar, tu_rl };

/* Custom IDataObject for H14K-6 */
typedef struct H14K_DObj H14K_DObj;
typedef struct {
    HRESULT (WINAPI *QI)(H14K_DObj *, const IID *, void **);
    ULONG (WINAPI *AddRef)(H14K_DObj *);
    ULONG (WINAPI *Release)(H14K_DObj *);
    HRESULT (WINAPI *GetData)(H14K_DObj *, FORMATETC *, STGMEDIUM *);
} H14K_DObjVtbl;
struct H14K_DObj {
    const H14K_DObjVtbl *lpVtbl;
    int mode; /* 1=release target_unk, 2=return CF_UNICODETEXT with TrackUnk */
    IUnknown *target_unk;
    H14K_REOle *target_ole;
    TrackUnk *tracker;
};
static HRESULT WINAPI do_qi(H14K_DObj *s, const IID *i, void **o) { (void)s;(void)i; *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI do_ar(H14K_DObj *s) { (void)s; return 1; }
static ULONG WINAPI do_rl(H14K_DObj *s) { (void)s; return 1; }
static HRESULT WINAPI do_getdata(H14K_DObj *s, FORMATETC *fe, STGMEDIUM *stg)
{
    if (s->mode == 1) {
        if (s->target_ole) { s->target_ole->lpVtbl->Release(s->target_ole); s->target_ole = NULL; }
        if (s->target_unk) { s->target_unk->lpVtbl->Release(s->target_unk); s->target_unk = NULL; }
        return E_FAIL;
    }
    if (s->mode == 2 && fe->cfFormat == CF_UNICODETEXT) {
        HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, 16);
        WCHAR *p = (WCHAR *)GlobalLock(hg);
        memcpy(p, L"Hello", 12);
        GlobalUnlock(hg);
        s->tracker->hglob = hg;
        s->tracker->refs = 1;
        stg->tymed = TYMED_HGLOBAL;
        stg->hGlobal = hg;
        stg->pUnkForRelease = (IUnknown *)s->tracker;
        return S_OK;
    }
    return DV_E_FORMATETC;
}
static const H14K_DObjVtbl g_do_vtbl = { do_qi, do_ar, do_rl, do_getdata };

typedef struct { H14K_REOle *ole; H14K_DObj *dobj; } ImportCallArg;
static void do_import_call(void *p)
{
    ImportCallArg *a = (ImportCallArg *)p;
    a->ole->lpVtbl->ImportDataObject(a->ole, a->dobj, CF_UNICODETEXT, NULL);
}

/* Minimal TOM ITextDocument / ITextRange vtables for H14K-20 */
typedef struct H14K_TomRange H14K_TomRange;
typedef struct {
    HRESULT (WINAPI *QI)(H14K_TomRange *, const IID *, void **);
    ULONG (WINAPI *AddRef)(H14K_TomRange *);
    ULONG (WINAPI *Release)(H14K_TomRange *);
    void *disp[4];
    HRESULT (WINAPI *GetText)(H14K_TomRange *, BSTR *);
    HRESULT (WINAPI *SetText)(H14K_TomRange *, BSTR);
    void *m9[3];
    HRESULT (WINAPI *GetFormattedText)(H14K_TomRange *, H14K_TomRange **);
    HRESULT (WINAPI *SetFormattedText)(H14K_TomRange *, H14K_TomRange *);
    HRESULT (WINAPI *GetStart)(H14K_TomRange *, LONG *);
    HRESULT (WINAPI *SetStart)(H14K_TomRange *, LONG);
    HRESULT (WINAPI *GetEnd)(H14K_TomRange *, LONG *);
    void *m17[12];
    HRESULT (WINAPI *InRange)(H14K_TomRange *, H14K_TomRange *, LONG *);
    HRESULT (WINAPI *InStory)(H14K_TomRange *, H14K_TomRange *, LONG *);
    HRESULT (WINAPI *IsEqual)(H14K_TomRange *, H14K_TomRange *, LONG *);
} H14K_TomRangeVtbl;
struct H14K_TomRange { const H14K_TomRangeVtbl *lpVtbl; };

typedef struct H14K_TomDoc H14K_TomDoc;
typedef struct {
    HRESULT (WINAPI *QI)(H14K_TomDoc *, const IID *, void **);
    ULONG (WINAPI *AddRef)(H14K_TomDoc *);
    ULONG (WINAPI *Release)(H14K_TomDoc *);
    void *disp[4];
    void *m7[17];
    HRESULT (WINAPI *Range)(H14K_TomDoc *, LONG, LONG, H14K_TomRange **);
} H14K_TomDocVtbl;
struct H14K_TomDoc { const H14K_TomDocVtbl *lpVtbl; };

/* Custom outer IUnknown to verify ReOuterPin pins outer during ole_ImportDataObject */
typedef struct {
    const IUnknownVtbl *lpVtbl;
    volatile LONG refs;
    int addrefs_seen;
    IUnknown *inner;
} OuterPinSpy;
static HRESULT WINAPI ops_qi(IUnknown *u, REFIID r, void **o)
{
    OuterPinSpy *s = (OuterPinSpy *)u;
    return s->inner ? s->inner->lpVtbl->QueryInterface(s->inner, r, o) : E_NOINTERFACE;
}
static ULONG WINAPI ops_ar(IUnknown *u)
{
    OuterPinSpy *s = (OuterPinSpy *)u;
    s->addrefs_seen++;
    return (ULONG)InterlockedIncrement(&s->refs);
}
static ULONG WINAPI ops_rl(IUnknown *u)
{
    OuterPinSpy *s = (OuterPinSpy *)u;
    LONG r = InterlockedDecrement(&s->refs);
    if (r == 0 && s->inner) { IUnknown *in = s->inner; s->inner = NULL; in->lpVtbl->Release(in); }
    return (ULONG)r;
}
static const IUnknownVtbl g_ops_vtbl = { ops_qi, ops_ar, ops_rl };

static int g_re_raise_en_change = 0; /* 1=RaiseException, 2=__builtin_longjmp */
static void *g_re_bjb[5];
static LRESULT CALLBACK re_host_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_COMMAND && HIWORD(wp) == EN_CHANGE && g_re_raise_en_change) {
        int mode = g_re_raise_en_change;
        g_re_raise_en_change = 0;
        if (mode == 2) __builtin_longjmp(g_re_bjb, 1);
        RaiseException(0xE0001440u, 0, 0, NULL);
    }
    return DefWindowProcW(h, m, wp, lp);
}
static __attribute__((noinline)) void clobber_stack(void)
{
    volatile unsigned char buf[2048];
    for (size_t i = 0; i < sizeof(buf); i++) buf[i] = 0xAA;
}
static __attribute__((noinline)) void call_import_bjb(H14K_REOle *ole, H14K_DObj *dobj)
{
    ole->lpVtbl->ImportDataObject(ole, dobj, CF_UNICODETEXT, NULL);
}
static __attribute__((noinline)) void call_re_settext_bjb(HWND re)
{
    SendMessageW(re, WM_SETTEXT, 0, (LPARAM)L"L1\r\nL2\r\nL3\r\nL4\r\nL5\r\nL6\r\nL7\r\nL8\r\nL9\r\nL10\r\nL11\r\nL12");
}

static const IID kIID_ITextDocument = { 0x8CC497C0u, 0xA1DFu, 0x11CEu, { 0x80, 0x98, 0x00, 0xAA, 0x00, 0x47, 0xBE, 0x5D } };

typedef struct {
    const H14K_TomRangeVtbl *lpVtbl;
    H14K_TomRange *victim;
} SelfDropRange;
static HRESULT WINAPI sdr_qi(H14K_TomRange *s, const IID *i, void **o) { (void)s;(void)i; *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI sdr_ar(H14K_TomRange *s) { (void)s; return 1; }
static ULONG WINAPI sdr_rl(H14K_TomRange *s) { (void)s; return 1; }
static HRESULT WINAPI sdr_getstart(H14K_TomRange *s, LONG *cp)
{
    SelfDropRange *r = (SelfDropRange *)s;
    if (r->victim) { r->victim->lpVtbl->Release(r->victim); r->victim = NULL; }
    *cp = 0;
    return S_OK;
}
static HRESULT WINAPI sdr_getend(H14K_TomRange *s, LONG *cp) { (void)s; *cp = 4; return S_OK; }

/* H14K-39 in_relayout SEH / longjmp test */
static int g_re_raise_scroll = 0; /* 1=RaiseException, 2=__builtin_longjmp */
static LRESULT CALLBACK re_sub_proc(HWND h, UINT m, WPARAM wp, LPARAM lp, UINT_PTR id, DWORD_PTR r)
{
    (void)id; (void)r;
    if (g_re_raise_scroll && (m == WM_NCCALCSIZE || m == WM_STYLECHANGED)) {
        int mode = g_re_raise_scroll;
        g_re_raise_scroll = 0;
        if (mode == 2) __builtin_longjmp(g_re_bjb, 1);
        RaiseException(0xE0001440u, 0, 0, NULL);
    }
    return DefSubclassProc(h, m, wp, lp);
}
static void do_re_settext(void *p)
{
    HWND re = (HWND)p;
    SendMessageW(re, WM_SETTEXT, 0, (LPARAM)L"L1\r\nL2\r\nL3\r\nL4\r\nL5\r\nL6\r\nL7\r\nL8\r\nL9\r\nL10\r\nL11\r\nL12");
}

static void test_h14k_richedit(void)
{
    HMODULE m = LoadLibraryW(L"msftedit.dll");
    CHECK(m != NULL, "H14K-6: LoadLibrary msftedit.dll failed");
    if (!m) return;

    typedef HRESULT (WINAPI *cts_t)(IUnknown *, void *, IUnknown **);
    typedef HRESULT (WINAPI *sts_t)(void *);
    cts_t pCTS = (cts_t)(void *)GetProcAddress(m, "CreateTextServices");
    sts_t pSTS = (sts_t)(void *)GetProcAddress(m, "ShutdownTextServices");
    const IID *pIID_TS = (const IID *)GetProcAddress(m, "IID_ITextServices");
    const IID *pIID_Ole = (const IID *)GetProcAddress(m, "IID_IRichEditOle");
    CHECK(pCTS && pSTS && pIID_TS && pIID_Ole, "H14K-6: missing msftedit exports");
    if (!pCTS || !pSTS || !pIID_TS || !pIID_Ole) return;

    /* H14K-20: NX ITextHost vtable slot must NOT be called */
    H14K_TextHostVtbl nx_th_vtbl = g_h14_th_vtbl;
    nx_th_vtbl.TxGetCharFormat = (HRESULT (RE_TC *)(H14K_TextHost *, const void **))(void *)g_nx_code;
    nx_th_vtbl.TxGetPropertyBits = (HRESULT (RE_TC *)(H14K_TextHost *, DWORD, DWORD *))(void *)g_nx_code;
    nx_th_vtbl.TxGetClientRect = (HRESULT (RE_TC *)(H14K_TextHost *, RECT *))(void *)g_nx_code;
    H14K_TextHost nx_th = { &nx_th_vtbl, { 0, 0, 200, 100 }, 0 };
    IUnknown *unk_nx = NULL;
    CHECK(pCTS(NULL, &nx_th, &unk_nx) == S_OK && unk_nx != NULL, "H14K-20: CreateTextServices NX host failed");
    if (unk_nx) unk_nx->lpVtbl->Release(unk_nx);

    /* H14K-20: ShutdownTextServices with NX Release slot */
    void *nx_vt[3] = { g_nx_code, g_nx_code, g_nx_code };
    void *nx_obj = (void *)nx_vt;
    pSTS(&nx_obj); /* must NOT jump to g_nx_code */

    /* H14K-65 & H14K-40: windowless EM_SETZOOM boundary + unprobed pointers */
    H14K_TextHost th = { &g_h14_th_vtbl, { 0, 0, 200, 100 }, 0 };
    IUnknown *unk = NULL;
    CHECK(pCTS(NULL, &th, &unk) == S_OK && unk != NULL, "H14K-65: CreateTextServices failed");
    if (unk) {
        H14K_TS *ts = NULL;
        CHECK(unk->lpVtbl->QueryInterface(unk, pIID_TS, (void **)&ts) == S_OK && ts != NULL,
              "H14K-65: QI ITextServices failed");
        if (ts) {
            LRESULT lr = 123;
            /* Win11: 1/64 and 64/1 are out of bounds (strictly between 1/64 and 64/1) */
            ts->lpVtbl->TxSendMessage(ts, WM_USER + 225 /* EM_SETZOOM */, 1, 64, &lr);
            CHECK(lr == FALSE, "H14K-65: windowless EM_SETZOOM(1,64) returned %ld (expected FALSE)", (long)lr);
            lr = 123;
            ts->lpVtbl->TxSendMessage(ts, WM_USER + 225 /* EM_SETZOOM */, 64, 1, &lr);
            CHECK(lr == FALSE, "H14K-65: windowless EM_SETZOOM(64,1) returned %ld (expected FALSE)", (long)lr);
            lr = 0;
            ts->lpVtbl->TxSendMessage(ts, WM_USER + 225 /* EM_SETZOOM */, 2, 1, &lr);
            CHECK(lr == TRUE, "H14K-65: windowless EM_SETZOOM(2,1) returned %ld (expected TRUE)", (long)lr);

            /* H14K-40: unprobed pointers in windowless ITextServices */
            ts->lpVtbl->TxSendMessage(ts, WM_USER + 224 /* EM_GETZOOM */, (WPARAM)g_noaccess, (LPARAM)g_noaccess, &lr);
            ts->lpVtbl->TxSendMessage(ts, WM_SETTEXT, 0, (LPARAM)g_noaccess, &lr);
            ts->lpVtbl->TxSendMessage(ts, WM_USER + 60 /* EM_GETOLEINTERFACE */, 0, (LPARAM)g_noaccess, &lr);
            CHECK(lr == 0, "H14K-40: windowless EM_GETOLEINTERFACE(noaccess) lr=%ld", (long)lr);
            ts->lpVtbl->TxSendMessage(ts, WM_GETTEXTLENGTH, 0, 0, (LRESULT *)(void *)g_noaccess);
            ts->lpVtbl->TxSetText(ts, (LPCWSTR)(void *)g_noaccess);
            CHECK(ts->lpVtbl->TxGetText(ts, (BSTR *)(void *)g_noaccess) < 0, "H14K-40: TxGetText(noaccess)");
            CHECK(ts->lpVtbl->TxGetHScroll(ts, (LONG *)(void *)g_noaccess, NULL, NULL, NULL, NULL) < 0, "H14K-40: TxGetHScroll(noaccess)");
            CHECK(ts->lpVtbl->TxGetVScroll(ts, (LONG *)(void *)g_noaccess, NULL, NULL, NULL, NULL) < 0, "H14K-40: TxGetVScroll(noaccess)");
            CHECK(ts->lpVtbl->TxQueryHitPoint(ts, 1, -1, NULL, NULL, NULL, NULL, (const RECT *)(void *)g_noaccess, 0, 0, (DWORD *)(void *)g_noaccess) < 0, "H14K-40: TxQueryHitPoint(noaccess)");
            CHECK(ts->lpVtbl->TxGetCurTargetX(ts, (LONG *)(void *)g_noaccess) < 0, "H14K-40: TxGetCurTargetX(noaccess)");
            CHECK(ts->lpVtbl->TxGetBaseLinePos(ts, (LONG *)(void *)g_noaccess) < 0, "H14K-40: TxGetBaseLinePos(noaccess)");
            CHECK(ts->lpVtbl->TxGetNaturalSize(ts, 1, NULL, NULL, NULL, 0, NULL, (LONG *)(void *)g_noaccess, (LONG *)(void *)g_noaccess) < 0, "H14K-40: TxGetNaturalSize(noaccess)");
            CHECK(ts->lpVtbl->TxGetDropTarget(ts, (void **)(void *)g_noaccess) < 0, "H14K-40: TxGetDropTarget(noaccess)");
            CHECK(ts->lpVtbl->TxGetCachedSize(ts, (DWORD *)(void *)g_noaccess, (DWORD *)(void *)g_noaccess) < 0, "H14K-40: TxGetCachedSize(noaccess)");
            ts->lpVtbl->Release(ts);
        }

        /* H14K-6b: aggregated windowless ITextServices — verify ReOuterPin holds outer across GetData */
        OuterPinSpy spy = { &g_ops_vtbl, 1, 0, NULL };
        CHECK(pCTS((IUnknown *)&spy, &th, &spy.inner) == S_OK && spy.inner != NULL,
              "H14K-6: aggregated CreateTextServices failed");
        if (spy.inner) {
            H14K_REOle *ole = NULL;
            CHECK(spy.inner->lpVtbl->QueryInterface(spy.inner, pIID_Ole, (void **)&ole) == S_OK && ole != NULL,
                  "H14K-6: QI IRichEditOle failed");
            if (ole) {
                int before_ar = spy.addrefs_seen;
                H14K_DObj dobj = { &g_do_vtbl, 1, (IUnknown *)&spy, ole, NULL };
                HRESULT ihr = ole->lpVtbl->ImportDataObject(ole, &dobj, CF_UNICODETEXT, NULL);
                CHECK(spy.addrefs_seen > before_ar, "H14K-6: ImportDataObject did not pin outer (ReOuterPin missing)");
                CHECK(spy.refs == 0 && spy.inner == NULL, "H14K-6: outer not cleanly released after ImportDataObject (refs=%ld)", (long)spy.refs);
                CHECK(ihr == (HRESULT)0x80040064 /* DV_E_FORMATETC */,
                      "H14K-6: ImportDataObject self-destroy hr=%#lx", (unsigned long)ihr);
            }
            if (spy.refs > 0) spy.lpVtbl->Release((IUnknown *)&spy);
        }
        if (unk) unk->lpVtbl->Release(unk);
    }

    /* Windowed RichEdit: H14K-6 SEH unwind, H14K-40, H14K-20 (TOM), H14K-39 (in_relayout SEH) */
    WNDCLASSW rwc;
    memset(&rwc, 0, sizeof(rwc));
    rwc.lpfnWndProc = re_host_proc;
    rwc.lpszClassName = L"H14KReHostCls";
    RegisterClassW(&rwc);
    HWND host = CreateWindowExW(0, L"H14KReHostCls", L"H14KReHost", WS_OVERLAPPEDWINDOW,
                                0, 0, 300, 120, NULL, NULL, NULL, NULL);
    HWND re = CreateWindowExW(0, L"RICHEDIT50W", L"Hello world",
                              WS_CHILD | WS_VISIBLE | ES_MULTILINE | ES_AUTOVSCROLL | WS_VSCROLL,
                              0, 0, 200, 40, host, (HMENU)601, NULL, NULL);
    CHECK(re != NULL, "H14K-40: RICHEDIT50W failed");
    if (re) {
        SendMessageW(re, WM_SETTEXT, 0, (LPARAM)g_noaccess); /* must not crash */
        CHECK(SendMessageW(re, WM_USER + 60 /* EM_GETOLEINTERFACE */, 0, (LPARAM)g_noaccess) == 0,
              "H14K-40: windowed EM_GETOLEINTERFACE(noaccess) succeeded");

        /* H14K-6a: SEH unwind from EN_CHANGE inside ole_ImportDataObject must release STGMEDIUM pUnkForRelease */
        H14K_REOle *reole = NULL;
        CHECK(SendMessageW(re, WM_USER + 60, 0, (LPARAM)&reole) != 0 && reole != NULL,
              "H14K-20: EM_GETOLEINTERFACE failed");
        if (reole) {
            SendMessageW(re, WM_USER + 69 /* EM_SETEVENTMASK */, 0, 1 /* ENM_CHANGE */);
            TrackUnk tracker = { &g_tu_vtbl, 0, NULL };
            H14K_DObj dobj = { &g_do_vtbl, 2, NULL, NULL, &tracker };
            g_re_raise_en_change = 1;
            ImportCallArg iarg = { reole, &dobj };
            struct seh_node sn6 = {0};
            int caught6 = h14k_seh_call(do_import_call, &iarg, &sn6);
            g_re_raise_en_change = 0;
            CHECK(caught6 == 1, "H14K-6: SEH unwind from EN_CHANGE not caught");
            CHECK(tracker.refs == 0, "H14K-6: STGMEDIUM pUnkForRelease leaked on SEH unwind (refs=%ld)", (long)tracker.refs);

            /* R1-1: non-RtlUnwind __builtin_longjmp out of ole_ImportDataObject + stack clobber must NOT stack-UAF StgUndo/DeadOleGuard */
            SendMessageW(re, WM_USER + 69 /* EM_SETEVENTMASK */, 0, 1 /* ENM_CHANGE */);
            TrackUnk tracker2 = { &g_tu_vtbl, 0, NULL };
            H14K_DObj dobj2 = { &g_do_vtbl, 2, NULL, NULL, &tracker2 };
            volatile int jumped6 = 0;
            g_re_raise_en_change = 2;
            if (__builtin_setjmp(g_re_bjb) == 0) call_import_bjb(reole, &dobj2);
            else jumped6 = 1;
            g_re_raise_en_change = 0;
            CHECK(jumped6 == 1, "H14K-6 R1-1: __builtin_longjmp not taken");
            clobber_stack();
            /* Trigger tt_undo_left() at a shallower stack frame than call_import_bjb -> ole_ImportDataObject */
            GetWindowSubclass(re, dummy_subclass, 0, NULL);
            CHECK(tracker2.refs == 0, "H14K-6 R1-1: StgUndo leaked after __builtin_longjmp+clobber (refs=%ld)", (long)tracker2.refs);
            SendMessageW(re, WM_USER + 69, 0, 0);

            /* H14K-20: TomRange NX COM + self-pin */
            H14K_TomDoc *td = NULL;
            CHECK(reole->lpVtbl->QI(reole, &kIID_ITextDocument, (void **)&td) == S_OK && td != NULL,
                  "H14K-20: QI ITextDocument failed");
            if (td) {
                H14K_TomRange *r = NULL;
                CHECK(td->lpVtbl->Range(td, 0, 3, &r) == S_OK && r != NULL, "H14K-20: Range failed");
                if (r) {
                    /* NX guest ITextRange */
                    H14K_TomRangeVtbl nx_rv;
                    memset(&nx_rv, 0, sizeof(nx_rv));
                    nx_rv.QI = (HRESULT (WINAPI *)(H14K_TomRange *, const IID *, void **))(void *)g_nx_code;
                    nx_rv.AddRef = (ULONG (WINAPI *)(H14K_TomRange *))(void *)g_nx_code;
                    nx_rv.Release = (ULONG (WINAPI *)(H14K_TomRange *))(void *)g_nx_code;
                    nx_rv.GetText = (HRESULT (WINAPI *)(H14K_TomRange *, BSTR *))(void *)g_nx_code;
                    nx_rv.GetStart = (HRESULT (WINAPI *)(H14K_TomRange *, LONG *))(void *)g_nx_code;
                    nx_rv.GetEnd = (HRESULT (WINAPI *)(H14K_TomRange *, LONG *))(void *)g_nx_code;
                    H14K_TomRange nx_r = { &nx_rv };
                    LONG bres = 0;
                    CHECK(r->lpVtbl->SetFormattedText(r, &nx_r) < 0, "H14K-20: SetFormattedText accepted NX range");
                    CHECK(r->lpVtbl->InRange(r, &nx_r, &bres) == S_FALSE, "H14K-20: InRange accepted NX range");
                    CHECK(r->lpVtbl->IsEqual(r, &nx_r, &bres) == S_FALSE, "H14K-20: IsEqual accepted NX range");

                    /* Self-pin test: guest GetStart releases the last ref to `r` */
                    H14K_TomRangeVtbl sdr_v;
                    memset(&sdr_v, 0, sizeof(sdr_v));
                    sdr_v.QI = sdr_qi; sdr_v.AddRef = sdr_ar; sdr_v.Release = sdr_rl;
                    sdr_v.GetStart = sdr_getstart; sdr_v.GetEnd = sdr_getend;
                    SelfDropRange sdr = { &sdr_v, r };
                    bres = 0;
                    HRESULT ir = r->lpVtbl->InRange(r, (H14K_TomRange *)&sdr, &bres);
                    CHECK(ir == S_OK && bres == -1, "H14K-20: InRange self-drop hr=%#lx b=%ld", (unsigned long)ir, (long)bres);
                    r = NULL; /* released by sdr_getstart */
                }
                td->lpVtbl->Release(td);
            }
            reole->lpVtbl->Release(reole);
        }

        /* H14K-39: in_relayout SEH + __builtin_longjmp unwind (R1-2) */
        SetWindowSubclass(re, re_sub_proc, 99, 0);
        g_re_raise_scroll = 1;
        struct seh_node sn = {0};
        h14k_seh_call(do_re_settext, (void *)re, &sn);
        g_re_raise_scroll = 0;
        SendMessageW(re, WM_SETTEXT, 0, (LPARAM)L"A\r\nB\r\nC\r\nD");
        LRESULT lc = SendMessageW(re, EM_GETLINECOUNT, 0, 0);
        CHECK(lc == 4, "H14K-39: in_relayout stuck after SEH unwind (EM_GETLINECOUNT=%ld)", (long)lc);

        /* R1-2: __builtin_longjmp out of ensure_layout -> direct EM_GETLINECOUNT must drain in_relayout via tt_undo_left() */
        SendMessageW(re, WM_SETTEXT, 0, (LPARAM)L"Short");
        SendMessageW(re, EM_GETLINECOUNT, 0, 0);
        volatile int jumped39 = 0;
        g_re_raise_scroll = 2;
        if (__builtin_setjmp(g_re_bjb) == 0) call_re_settext_bjb(re);
        else jumped39 = 1;
        g_re_raise_scroll = 0;
        RemoveWindowSubclass(re, re_sub_proc, 99);
        clobber_stack();
        LRESULT lc2 = SendMessageW(re, EM_GETLINECOUNT, 0, 0);
        CHECK(lc2 >= 10, "H14K-39 R1-2: in_relayout stuck after __builtin_longjmp (jumped=%d lc2=%ld)", jumped39, (long)lc2);
    }
    if (host) DestroyWindow(host);
}

/* ---- H14K-21, H14K-41, H14K-63: comdlg32 ---- */
typedef struct H14K_SI H14K_SI;
typedef struct {
    HRESULT (WINAPI *QI)(H14K_SI *, const IID *, void **);
    ULONG (WINAPI *AddRef)(H14K_SI *);
    ULONG (WINAPI *Release)(H14K_SI *);
    void *m3;
    void *m4;
    HRESULT (WINAPI *GetDisplayName)(H14K_SI *, DWORD, WCHAR **);
} H14K_SIVtbl;
struct H14K_SI { const H14K_SIVtbl *lpVtbl; };

static HRESULT WINAPI badsi_qi(H14K_SI *s, const IID *i, void **o) { (void)s;(void)i; *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI badsi_ar(H14K_SI *s) { (void)s; return 1; }
static ULONG WINAPI badsi_rl(H14K_SI *s) { (void)s; return 1; }
static HRESULT WINAPI badsi_gdn(H14K_SI *s, DWORD sigdn, WCHAR **out)
{
    (void)s; (void)sigdn;
    *out = (WCHAR *)(void *)g_noaccess; /* unreadable pointer returned with S_OK */
    return S_OK;
}

typedef struct H14K_FOD H14K_FOD;
typedef struct {
    HRESULT (WINAPI *QI)(H14K_FOD *, const IID *, void **);
    ULONG (WINAPI *AddRef)(H14K_FOD *);
    ULONG (WINAPI *Release)(H14K_FOD *);
    HRESULT (WINAPI *Show)(H14K_FOD *, HWND);
    HRESULT (WINAPI *SetFileTypes)(H14K_FOD *, UINT, const void *);
    HRESULT (WINAPI *SetFileTypeIndex)(H14K_FOD *, UINT);
    HRESULT (WINAPI *GetFileTypeIndex)(H14K_FOD *, UINT *);
    HRESULT (WINAPI *Advise)(H14K_FOD *, void *, DWORD *);
    HRESULT (WINAPI *Unadvise)(H14K_FOD *, DWORD);
    HRESULT (WINAPI *SetOptions)(H14K_FOD *, DWORD);
    HRESULT (WINAPI *GetOptions)(H14K_FOD *, DWORD *);
    HRESULT (WINAPI *SetDefaultFolder)(H14K_FOD *, void *);
    HRESULT (WINAPI *SetFolder)(H14K_FOD *, void *);
    HRESULT (WINAPI *GetFolder)(H14K_FOD *, void **);
    HRESULT (WINAPI *GetCurrentSelection)(H14K_FOD *, void **);
    HRESULT (WINAPI *SetFileName)(H14K_FOD *, const WCHAR *);
    HRESULT (WINAPI *GetFileName)(H14K_FOD *, WCHAR **);
    HRESULT (WINAPI *SetTitle)(H14K_FOD *, const WCHAR *);
    HRESULT (WINAPI *SetOkButtonLabel)(H14K_FOD *, const WCHAR *);
    HRESULT (WINAPI *SetFileNameLabel)(H14K_FOD *, const WCHAR *);
    HRESULT (WINAPI *GetResult)(H14K_FOD *, void **);
    HRESULT (WINAPI *AddPlace)(H14K_FOD *, void *, int);
    HRESULT (WINAPI *SetDefaultExtension)(H14K_FOD *, const WCHAR *);
    HRESULT (WINAPI *Close)(H14K_FOD *, HRESULT);
    HRESULT (WINAPI *SetClientGuid)(H14K_FOD *, const GUID *);
    HRESULT (WINAPI *ClearClientData)(H14K_FOD *);
    HRESULT (WINAPI *SetFilter)(H14K_FOD *, void *);
    HRESULT (WINAPI *GetResults)(H14K_FOD *, void **);
} H14K_FODVtbl;
struct H14K_FOD { const H14K_FODVtbl *lpVtbl; };

static const CLSID kCLSID_FileOpenDialog = { 0xDC1C5A9Cu, 0xE88Au, 0x4DDEu, { 0xA5, 0xA1, 0x60, 0xF8, 0x2A, 0x20, 0xAE, 0xF7 } };
static const IID kIID_IFileOpenDialog    = { 0xD57C7288u, 0xD4ADu, 0x4768u, { 0xBE, 0x02, 0x9D, 0x96, 0x95, 0x32, 0xD9, 0x60 } };

static void test_h14k_comdlg(void)
{
    /* H14K-41: unprobed OFN and BROWSEINFO */
    HMODULE cd = LoadLibraryW(L"comdlg32.dll");
    CHECK(cd != NULL, "H14K-41: LoadLibrary comdlg32.dll failed");
    if (cd) {
        BOOL (WINAPI *pGofnW)(LPOPENFILENAMEW) = (BOOL (WINAPI *)(LPOPENFILENAMEW))(void *)GetProcAddress(cd, "GetOpenFileNameW");
        BOOL (WINAPI *pGofnA)(LPOPENFILENAMEA) = (BOOL (WINAPI *)(LPOPENFILENAMEA))(void *)GetProcAddress(cd, "GetOpenFileNameA");
        CHECK(pGofnW && !pGofnW((LPOPENFILENAMEW)(void *)g_noaccess), "H14K-41: GetOpenFileNameW(noaccess)");
        CHECK(pGofnA && !pGofnA((LPOPENFILENAMEA)(void *)g_noaccess), "H14K-41: GetOpenFileNameA(noaccess)");
    }
    CHECK(SHBrowseForFolderW((LPBROWSEINFOW)(void *)g_noaccess) == NULL, "H14K-41: SHBrowseForFolderW(noaccess)");
    CHECK(SHBrowseForFolderA((LPBROWSEINFOA)(void *)g_noaccess) == NULL, "H14K-41: SHBrowseForFolderA(noaccess)");

    /* H14K-21 & H14K-41: IFileOpenDialog */
    HRESULT co = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    H14K_FOD *fod = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_FileOpenDialog, NULL, CLSCTX_INPROC_SERVER, &kIID_IFileOpenDialog, (void **)&fod);
    CHECK(hr == S_OK && fod != NULL, "H14K-21: CoCreateInstance FileOpenDialog hr=%#lx", (unsigned long)hr);
    if (fod) {
        /* H14K-21a: NX IShellItem::GetDisplayName */
        H14K_SIVtbl nx_si_vt = {
            (HRESULT (WINAPI *)(H14K_SI *, const IID *, void **))(void *)g_nx_code,
            (ULONG (WINAPI *)(H14K_SI *))(void *)g_nx_code,
            (ULONG (WINAPI *)(H14K_SI *))(void *)g_nx_code,
            g_nx_code, g_nx_code,
            (HRESULT (WINAPI *)(H14K_SI *, DWORD, WCHAR **))(void *)g_nx_code
        };
        H14K_SI nx_si = { &nx_si_vt };
        fod->lpVtbl->SetFolder(fod, &nx_si); /* must NOT jump to g_nx_code */

        /* H14K-21b: IShellItem returning unreadable WCHAR* */
        H14K_SIVtbl bad_si_vt = { badsi_qi, badsi_ar, badsi_rl, (void *)badsi_ar, (void *)badsi_rl, badsi_gdn };
        H14K_SI bad_si = { &bad_si_vt };
        fod->lpVtbl->SetFolder(fod, &bad_si); /* must NOT crash reading *p */

        /* H14K-41: unprobed in/out pointers on IFileOpenDialog */
        CHECK(fod->lpVtbl->GetFileTypeIndex(fod, (UINT *)(void *)g_noaccess) < 0, "H14K-41: GetFileTypeIndex(noaccess)");
        CHECK(fod->lpVtbl->GetOptions(fod, (DWORD *)(void *)g_noaccess) < 0, "H14K-41: GetOptions(noaccess)");
        CHECK(fod->lpVtbl->SetTitle(fod, (const WCHAR *)(void *)g_noaccess) < 0, "H14K-41: SetTitle(noaccess)");
        CHECK(fod->lpVtbl->SetFileName(fod, (const WCHAR *)(void *)g_noaccess) < 0, "H14K-41: SetFileName(noaccess)");
        CHECK(fod->lpVtbl->GetResult(fod, (void **)(void *)g_noaccess) < 0, "H14K-41: GetResult(noaccess)");
        CHECK(fod->lpVtbl->GetResults(fod, (void **)(void *)g_noaccess) < 0, "H14K-41: GetResults(noaccess)");

        fod->lpVtbl->Release(fod);
    }
    if (SUCCEEDED(co)) CoUninitialize();
}

int main(void)
{
    INITCOMMONCONTROLSEX icc = { sizeof(icc), ICC_WIN95_CLASSES | ICC_COOL_CLASSES | ICC_BAR_CLASSES | ICC_TREEVIEW_CLASSES };
    InitCommonControlsEx(&icc);
    init_guard_pages();
    if (!g_noaccess) return 1;

    test_h14k_5_imagelist_duplicate();
    test_h14k_19_pager_acp();
    test_h14k_22_37_comctl32();
    test_h14k_7_8_42_toolbar();
    test_h14k_43_treeview();
    test_h14k_45_controls();
    test_h14k_richedit();
    test_h14k_comdlg();

    if (g_fail) {
        printf("TEST_H14K_CTRLS_1440 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_H14K_CTRLS_1440 OK\n");
    return 0;
}
