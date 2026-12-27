/*
 * Sweep 122 Wave C regression tests (Win11 26100 ground-truth parity):
 *   S122-OPEN-5  : ModifyMenuW/A without MF_POPUP preserves submenu (does not destroy)
 *   S122-OPEN-6  : CopyImage(IMAGE_BITMAP) ignores LR_COPYDELETEORG & LR_COPYRETURNORG
 *   S122-OPEN-7  : ShowCaret on visible caret -> TRUE no-op (GLE preserved); SetCaretBlinkTime(0) -> TRUE (GLE preserved)
 *   S122-OPEN-8  : ListView LVM_INSERTITEMW/A rejects negative iItem (-1) on both normal & LVS_OWNERDATA
 *   S122-OPEN-9  : ProgressBar PBM_SETPOS/DELTAPOS/STEPIT signed old on x64 + inverted range (lo > hi) clamps to lo
 *   S122-OPEN-20 : DestroyAcceleratorTable sets ERROR_INVALID_ACCEL_HANDLE (1403) on invalid/NULL/destroyed handle
 *   S122-OPEN-21 : ListView LVM_SORTITEMS/LVM_SORTITEMSEX with NULL comparator -> TRUE no-op (non-NULL bad -> FALSE)
 *   S122-OPEN-22 : Trackbar TBM_GETTIC / TBM_GETTICPOS preserve insertion order (no sort)
 *   S122-OPEN-28 : SetWindowRgn with non-region GDI handle returns 0 preserving LastError
 */
#define UNICODE
#define _UNICODE
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <commctrl.h>
#include <stdio.h>
#include <string.h>

static int fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        fails++; \
    } \
} while (0)

static void test_open5_modify_menu(void)
{
    HMENU m = CreateMenu();
    HMENU sub1 = CreatePopupMenu();
    HMENU sub2 = CreatePopupMenu();
    CHECK(m && sub1 && sub2, "CreateMenu/CreatePopupMenu");
    CHECK(AppendMenuW(m, MF_POPUP, (UINT_PTR)sub1, L"Pop"), "AppendMenuW popup");

    /* ModifyMenuW without MF_POPUP must keep sub1 attached and alive */
    CHECK(ModifyMenuW(m, 0, MF_BYPOSITION | MF_STRING, 200, L"Renamed"), "ModifyMenuW no MF_POPUP");
    CHECK(IsMenu(sub1) != 0, "S122-OPEN-5: sub1 must stay valid after ModifyMenuW without MF_POPUP");
    CHECK(GetSubMenu(m, 0) == sub1, "S122-OPEN-5: GetSubMenu must stay sub1");
    CHECK(GetMenuItemID(m, 0) == (UINT)-1, "S122-OPEN-5: GetMenuItemID must stay -1 (got %u)", GetMenuItemID(m, 0));

    /* ModifyMenuA sibling without MF_POPUP must also preserve sub1 */
    CHECK(ModifyMenuA(m, 0, MF_BYPOSITION | MF_STRING, 201, "RenamedA"), "ModifyMenuA no MF_POPUP");
    CHECK(IsMenu(sub1) != 0, "S122-OPEN-5: sub1 must stay valid after ModifyMenuA without MF_POPUP");
    CHECK(GetSubMenu(m, 0) == sub1, "S122-OPEN-5: GetSubMenu must stay sub1 after ModifyMenuA");
    CHECK(GetMenuItemID(m, 0) == (UINT)-1, "S122-OPEN-5: GetMenuItemID must stay -1 after ModifyMenuA");

    /* ModifyMenuW with MF_POPUP same submenu keeps sub1 alive */
    CHECK(ModifyMenuW(m, 0, MF_BYPOSITION | MF_POPUP, (UINT_PTR)sub1, L"SameSub"), "ModifyMenuW same MF_POPUP");
    CHECK(IsMenu(sub1) != 0 && GetSubMenu(m, 0) == sub1, "S122-OPEN-5: same submenu stays alive");

    /* ModifyMenuW with MF_POPUP different submenu replaces & destroys old sub1 */
    CHECK(ModifyMenuW(m, 0, MF_BYPOSITION | MF_POPUP, (UINT_PTR)sub2, L"NewSub"), "ModifyMenuW new MF_POPUP");
    CHECK(!IsMenu(sub1), "S122-OPEN-5: replaced sub1 must be destroyed when MF_POPUP swaps submenu");
    CHECK(IsMenu(sub2) != 0 && GetSubMenu(m, 0) == sub2, "S122-OPEN-5: sub2 must now be attached");

    DestroyMenu(m);
}

static void test_open6_copyimage_bitmap(void)
{
    HBITMAP b1 = CreateBitmap(8, 8, 1, 1, NULL);
    HBITMAP b2 = CreateBitmap(8, 8, 1, 32, NULL);
    CHECK(b1 && b2, "CreateBitmap");

    HBITMAP c1 = (HBITMAP)CopyImage(b1, IMAGE_BITMAP, 0, 0, LR_COPYDELETEORG);
    CHECK(c1 != NULL && c1 != b1, "S122-OPEN-6: CopyImage(LR_COPYDELETEORG) must return new bitmap");
    CHECK(GetObjectType(b1) == OBJ_BITMAP, "S122-OPEN-6: b1 must NOT be deleted on IMAGE_BITMAP (type=%lu)", (unsigned long)GetObjectType(b1));
    CHECK(GetObjectType(c1) == OBJ_BITMAP, "S122-OPEN-6: c1 must be valid bitmap");

    HBITMAP c2 = (HBITMAP)CopyImage(b2, IMAGE_BITMAP, 0, 0, LR_COPYRETURNORG | LR_COPYDELETEORG);
    CHECK(c2 != NULL && c2 != b2, "S122-OPEN-6: CopyImage(LR_COPYRETURNORG|LR_COPYDELETEORG) ignores both on IMAGE_BITMAP");
    CHECK(GetObjectType(b2) == OBJ_BITMAP, "S122-OPEN-6: b2 must NOT be deleted (type=%lu)", (unsigned long)GetObjectType(b2));
    CHECK(GetObjectType(c2) == OBJ_BITMAP, "S122-OPEN-6: c2 must be valid bitmap");

    DeleteObject(c1);
    DeleteObject(c2);
    DeleteObject(b1);
    DeleteObject(b2);

    /* Scaled & monochrome LoadImageW(IMAGE_BITMAP) must not leak the intermediate HBITMAP */
    DWORD gdi0 = GetGuiResources(GetCurrentProcess(), GR_GDIOBJECTS);
    for (int i = 0; i < 32; i++) {
        HBITMAP s = (HBITMAP)LoadImageW(NULL, MAKEINTRESOURCEW(32759), IMAGE_BITMAP, 8, 8, 0);
        CHECK(s != NULL, "LoadImageW scaled bitmap[%d]", i);
        if (s) DeleteObject(s);
        HBITMAP m = (HBITMAP)LoadImageW(NULL, MAKEINTRESOURCEW(32759), IMAGE_BITMAP, 0, 0, LR_MONOCHROME);
        CHECK(m != NULL, "LoadImageW mono bitmap[%d]", i);
        if (m) DeleteObject(m);
    }
    DWORD gdi1 = GetGuiResources(GetCurrentProcess(), GR_GDIOBJECTS);
    CHECK(gdi1 == gdi0, "S122-OPEN-6 leak: LoadImageW scaled/mono leaked %lu GDI objects (before=%lu after=%lu)",
          (unsigned long)(gdi1 - gdi0), (unsigned long)gdi0, (unsigned long)gdi1);
}

static void test_open7_caret(HWND w)
{
    CHECK(CreateCaret(w, NULL, 2, 12), "CreateCaret");
    CHECK(ShowCaret(w), "first ShowCaret");

    /* Showing an already-visible caret is a TRUE no-op leaving LastError untouched */
    SetLastError(0x13579u);
    BOOL r2 = ShowCaret(w);
    DWORD e2 = GetLastError();
    CHECK(r2 == TRUE && e2 == 0x13579u, "S122-OPEN-7: ShowCaret(visible) r=%d gle=%lu", r2, (unsigned long)e2);

    SetLastError(0x13579u);
    BOOL r3 = ShowCaret(NULL);
    DWORD e3 = GetLastError();
    CHECK(r3 == TRUE && e3 == 0x13579u, "S122-OPEN-7: ShowCaret(NULL, visible) r=%d gle=%lu", r3, (unsigned long)e3);

    /* Nested HideCaret / ShowCaret still balances and stays no-op past 0 */
    CHECK(HideCaret(w) && HideCaret(w), "nested HideCaret");
    CHECK(ShowCaret(w) && ShowCaret(w) && ShowCaret(w), "nested ShowCaret + extra");

    CHECK(DestroyCaret(), "DestroyCaret");
    SetLastError(0);
    CHECK(!ShowCaret(w) && GetLastError() == ERROR_ACCESS_DENIED, "ShowCaret without caret -> ACCESS_DENIED");

    /* SetCaretBlinkTime(0) succeeds leaving LastError untouched */
    UINT orig_bt = GetCaretBlinkTime();
    SetLastError(0x2468Au);
    BOOL bt0 = SetCaretBlinkTime(0);
    DWORD bte = GetLastError();
    CHECK(bt0 == TRUE && bte == 0x2468Au && GetCaretBlinkTime() == 0,
          "S122-OPEN-7: SetCaretBlinkTime(0) r=%d gle=%lu got=%u", bt0, (unsigned long)bte, GetCaretBlinkTime());
    CHECK(SetCaretBlinkTime(orig_bt), "restore blink time");
}

static void test_open8_21_listview(HWND parent)
{
    HWND lv = CreateWindowExW(0, WC_LISTVIEWW, L"", WS_CHILD | LVS_REPORT,
                              0, 0, 200, 120, parent, (HMENU)101, NULL, NULL);
    CHECK(lv != NULL, "create normal ListView");
    if (lv) {
        LVITEMW it;
        memset(&it, 0, sizeof(it));
        it.mask = LVIF_TEXT | LVIF_PARAM;
        it.iItem = 0;
        it.pszText = (LPWSTR)L"First";
        it.lParam = 10;
        CHECK(SendMessageW(lv, LVM_INSERTITEMW, 0, (LPARAM)&it) == 0, "insert 0");

        /* S122-OPEN-8: negative iItem must be rejected (-1) for both W and A */
        it.iItem = -1;
        it.pszText = (LPWSTR)L"NegW";
        CHECK(SendMessageW(lv, LVM_INSERTITEMW, 0, (LPARAM)&it) == -1, "S122-OPEN-8: LVM_INSERTITEMW(-1) must return -1");

        LVITEMA ita;
        memset(&ita, 0, sizeof(ita));
        ita.mask = LVIF_TEXT;
        ita.iItem = -5;
        ita.pszText = (LPSTR)"NegA";
        CHECK(SendMessageA(lv, LVM_INSERTITEMA, 0, (LPARAM)&ita) == -1, "S122-OPEN-8: LVM_INSERTITEMA(-5) must return -1");
        CHECK(SendMessageW(lv, LVM_GETITEMCOUNT, 0, 0) == 1, "S122-OPEN-8: count unchanged after negative inserts");

        /* Out-of-bounds positive iItem still clamps to end */
        it.iItem = 9999;
        it.pszText = (LPWSTR)L"Second";
        it.lParam = 20;
        CHECK(SendMessageW(lv, LVM_INSERTITEMW, 0, (LPARAM)&it) == 1, "S122-OPEN-8: iItem=9999 clamps to 1");
        CHECK(SendMessageW(lv, LVM_GETITEMCOUNT, 0, 0) == 2, "count == 2");

        /* S122-OPEN-21: NULL comparator -> TRUE no-op, preserving item order */
        CHECK(SendMessageW(lv, LVM_SORTITEMS, 0, 0) == TRUE, "S122-OPEN-21: LVM_SORTITEMS(NULL) -> TRUE");
        CHECK(SendMessageW(lv, LVM_SORTITEMSEX, 0, 0) == TRUE, "S122-OPEN-21: LVM_SORTITEMSEX(NULL) -> TRUE");
        LVITEMW q;
        memset(&q, 0, sizeof(q));
        q.mask = LVIF_PARAM;
        q.iItem = 0;
        CHECK(SendMessageW(lv, LVM_GETITEMW, 0, (LPARAM)&q) && q.lParam == 10, "item 0 intact after NULL sort");
        q.iItem = 1;
        CHECK(SendMessageW(lv, LVM_GETITEMW, 0, (LPARAM)&q) && q.lParam == 20, "item 1 intact after NULL sort");

        /* Non-NULL non-executable comparator must still return FALSE */
        void *na = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
        if (na) {
            CHECK(SendMessageW(lv, LVM_SORTITEMS, 0, (LPARAM)na) == FALSE, "LVM_SORTITEMS(NOACCESS) -> FALSE");
            CHECK(SendMessageW(lv, LVM_SORTITEMSEX, 0, (LPARAM)na) == FALSE, "LVM_SORTITEMSEX(NOACCESS) -> FALSE");
            VirtualFree(na, 0, MEM_RELEASE);
        }
        DestroyWindow(lv);
    }

    /* Owner-data ListView: negative iItem rejected, NULL sort returns FALSE */
    HWND lv_od = CreateWindowExW(0, WC_LISTVIEWW, L"", WS_CHILD | LVS_REPORT | LVS_OWNERDATA,
                                 0, 0, 200, 120, parent, (HMENU)102, NULL, NULL);
    CHECK(lv_od != NULL, "create LVS_OWNERDATA ListView");
    if (lv_od) {
        LVITEMW it;
        memset(&it, 0, sizeof(it));
        it.iItem = 0;
        CHECK(SendMessageW(lv_od, LVM_INSERTITEMW, 0, (LPARAM)&it) == 0, "ownerdata insert 0");
        it.iItem = -1;
        CHECK(SendMessageW(lv_od, LVM_INSERTITEMW, 0, (LPARAM)&it) == -1, "S122-OPEN-8: ownerdata iItem=-1 -> -1");
        it.iItem = -7;
        CHECK(SendMessageA(lv_od, LVM_INSERTITEMA, 0, (LPARAM)&it) == -1, "S122-OPEN-8: ownerdata A iItem=-7 -> -1");
        CHECK(SendMessageW(lv_od, LVM_GETITEMCOUNT, 0, 0) == 1, "ownerdata count stays 1");
        it.iItem = 9999;
        CHECK(SendMessageW(lv_od, LVM_INSERTITEMW, 0, (LPARAM)&it) == 1, "ownerdata iItem=9999 clamps to 1");
        CHECK(SendMessageW(lv_od, LVM_SORTITEMS, 0, 0) == FALSE, "S122-OPEN-21: ownerdata LVM_SORTITEMS(NULL) -> FALSE");
        DestroyWindow(lv_od);
    }
}

static void test_open9_progress(HWND parent)
{
    HWND pb = CreateWindowExW(0, PROGRESS_CLASSW, L"", WS_CHILD,
                              0, 0, 200, 24, parent, (HMENU)103, NULL, NULL);
    CHECK(pb != NULL, "create ProgressBar");
    if (!pb) return;

    SendMessageW(pb, PBM_SETRANGE32, (WPARAM)-50, (LPARAM)50);
    SendMessageW(pb, PBM_SETPOS, (WPARAM)-20, 0);
    CHECK(SendMessageW(pb, PBM_GETPOS, 0, 0) == -20, "PBM_GETPOS == -20");

    /* Signed negative old return (must sign-extend on x64, not 0xFFFFFFEC) */
    LRESULT old1 = SendMessageW(pb, PBM_SETPOS, (WPARAM)-10, 0);
    CHECK(old1 == (LRESULT)-20, "S122-OPEN-9: PBM_SETPOS old=%lld want -20", (long long)old1);

    LRESULT old2 = SendMessageW(pb, PBM_DELTAPOS, (WPARAM)5, 0);
    CHECK(old2 == (LRESULT)-10 && SendMessageW(pb, PBM_GETPOS, 0, 0) == -5,
          "S122-OPEN-9: PBM_DELTAPOS old=%lld pos=%lld", (long long)old2, (long long)SendMessageW(pb, PBM_GETPOS, 0, 0));

    SendMessageW(pb, PBM_SETSTEP, 5, 0);
    LRESULT old3 = SendMessageW(pb, PBM_STEPIT, 0, 0);
    CHECK(old3 == (LRESULT)-5 && SendMessageW(pb, PBM_GETPOS, 0, 0) == 0,
          "S122-OPEN-9: PBM_STEPIT old=%lld pos=%lld", (long long)old3, (long long)SendMessageW(pb, PBM_GETPOS, 0, 0));

    /* Inverted range (lo=100 > hi=50): clamps to lo (100) */
    SendMessageW(pb, PBM_SETRANGE32, (WPARAM)100, (LPARAM)50);
    PBRANGE rng = { 0, 0 };
    SendMessageW(pb, PBM_GETRANGE, TRUE, (LPARAM)&rng);
    CHECK(rng.iLow == 100 && rng.iHigh == 50, "inverted range stored (lo=%d hi=%d)", rng.iLow, rng.iHigh);
    CHECK(SendMessageW(pb, PBM_GETPOS, 0, 0) == 100, "S122-OPEN-9: inverted range clamps pos to lo=100 (got %lld)",
          (long long)SendMessageW(pb, PBM_GETPOS, 0, 0));
    SendMessageW(pb, PBM_SETPOS, (WPARAM)75, 0);
    CHECK(SendMessageW(pb, PBM_GETPOS, 0, 0) == 100, "S122-OPEN-9: PBM_SETPOS in inverted range clamps to 100");
    SendMessageW(pb, PBM_DELTAPOS, (WPARAM)-10, 0);
    CHECK(SendMessageW(pb, PBM_GETPOS, 0, 0) == 100, "S122-OPEN-9: PBM_DELTAPOS in inverted range clamps to 100");

    DestroyWindow(pb);
}

static void test_open20_accel(void)
{
    ACCEL acc = { FVIRTKEY, 'A', 1001 };
    HACCEL ha = CreateAcceleratorTableW(&acc, 1);
    CHECK(ha != NULL, "CreateAcceleratorTableW");
    CHECK(DestroyAcceleratorTable(ha) == TRUE, "first DestroyAcceleratorTable");

    /* Destroy already-destroyed handle -> FALSE + ERROR_INVALID_ACCEL_HANDLE (1403) */
    SetLastError(0x7777u);
    CHECK(!DestroyAcceleratorTable(ha) && GetLastError() == ERROR_INVALID_ACCEL_HANDLE,
          "S122-OPEN-20: double destroy gle=%lu want 1403", (unsigned long)GetLastError());

    /* Destroy NULL -> FALSE + 1403 */
    SetLastError(0x7777u);
    CHECK(!DestroyAcceleratorTable(NULL) && GetLastError() == ERROR_INVALID_ACCEL_HANDLE,
          "S122-OPEN-20: NULL destroy gle=%lu want 1403", (unsigned long)GetLastError());

    /* Destroy bogus tag -> FALSE + 1403 */
    SetLastError(0x7777u);
    CHECK(!DestroyAcceleratorTable((HACCEL)(ULONG_PTR)0x12345u) && GetLastError() == ERROR_INVALID_ACCEL_HANDLE,
          "S122-OPEN-20: bogus tag destroy gle=%lu want 1403", (unsigned long)GetLastError());

    /* Destroy high-bit handle -> FALSE + 1403 */
    SetLastError(0x7777u);
    HACCEL hi = (HACCEL)(ULONG_PTR)(sizeof(void *) > 4 ? (ULONG_PTR)0x100000001ULL : (ULONG_PTR)0x80000001u);
    CHECK(!DestroyAcceleratorTable(hi) && GetLastError() == ERROR_INVALID_ACCEL_HANDLE,
          "S122-OPEN-20: high-bit handle destroy gle=%lu want 1403", (unsigned long)GetLastError());
}

static void test_open22_trackbar(HWND parent)
{
    HWND tb = CreateWindowExW(0, TRACKBAR_CLASSW, L"", WS_CHILD,
                              0, 0, 220, 30, parent, (HMENU)104, NULL, NULL);
    CHECK(tb != NULL, "create Trackbar");
    if (!tb) return;

    SendMessageW(tb, TBM_SETRANGE, FALSE, MAKELPARAM(-10, 10));
    SendMessageW(tb, TBM_CLEARTICS, FALSE, 0);
    CHECK(SendMessageW(tb, TBM_SETTIC, 0, 5) == TRUE, "TBM_SETTIC 5");
    CHECK(SendMessageW(tb, TBM_SETTIC, 0, -5) == TRUE, "TBM_SETTIC -5");
    CHECK(SendMessageW(tb, TBM_SETTIC, 0, 0) == TRUE, "TBM_SETTIC 0");

    /* S122-OPEN-22: insertion order (5, -5, 0), NOT sorted (-5, 0, 5) */
    CHECK(SendMessageW(tb, TBM_GETTIC, 0, 0) == 5, "S122-OPEN-22: tic[0]=%lld want 5", (long long)SendMessageW(tb, TBM_GETTIC, 0, 0));
    CHECK(SendMessageW(tb, TBM_GETTIC, 1, 0) == -5, "S122-OPEN-22: tic[1]=%lld want -5", (long long)SendMessageW(tb, TBM_GETTIC, 1, 0));
    CHECK(SendMessageW(tb, TBM_GETTIC, 2, 0) == 0, "S122-OPEN-22: tic[2]=%lld want 0", (long long)SendMessageW(tb, TBM_GETTIC, 2, 0));
    CHECK(SendMessageW(tb, TBM_GETTIC, 3, 0) == -1, "tic[3] OOB");

    int p0 = (int)SendMessageW(tb, TBM_GETTICPOS, 0, 0); /* val 5 */
    int p1 = (int)SendMessageW(tb, TBM_GETTICPOS, 1, 0); /* val -5 */
    int p2 = (int)SendMessageW(tb, TBM_GETTICPOS, 2, 0); /* val 0 */
    CHECK(p1 > 0 && p2 > p1 && p0 > p2, "S122-OPEN-22: TBM_GETTICPOS insertion order p0(5)=%d p2(0)=%d p1(-5)=%d", p0, p2, p1);

    DestroyWindow(tb);
}

static void test_open28_setwindowrgn(HWND w)
{
    HBRUSH br = CreateSolidBrush(RGB(1, 2, 3));
    CHECK(br != NULL, "CreateSolidBrush");

    SetLastError(0x55AAu);
    int r = SetWindowRgn(w, (HRGN)br, FALSE);
    DWORD gle = GetLastError();
    CHECK(r == 0 && gle == 0x55AAu, "S122-OPEN-28: SetWindowRgn(HBRUSH) r=%d gle=0x%lx want 0x55AA", r, (unsigned long)gle);
    CHECK(GetObjectType(br) == OBJ_BRUSH, "S122-OPEN-28: HBRUSH must not be deleted");
    DeleteObject(br);

    SetLastError(0x55AAu);
    CHECK(SetWindowRgn((HWND)(ULONG_PTR)0xdead0u, NULL, FALSE) == 0 && GetLastError() == ERROR_INVALID_WINDOW_HANDLE,
          "SetWindowRgn(bad hwnd) still sets ERROR_INVALID_WINDOW_HANDLE");
}

int main(void)
{
    INITCOMMONCONTROLSEX icc = { sizeof(icc), ICC_LISTVIEW_CLASSES | ICC_BAR_CLASSES | ICC_PROGRESS_CLASS };
    InitCommonControlsEx(&icc);

    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"S122U32ComctlWnd";
    RegisterClassW(&wc);

    HWND w = CreateWindowExW(0, wc.lpszClassName, L"S122", WS_OVERLAPPEDWINDOW,
                             0, 0, 300, 200, NULL, NULL, wc.hInstance, NULL);
    CHECK(w != NULL, "CreateWindowExW");
    if (w) {
        test_open5_modify_menu();
        test_open6_copyimage_bitmap();
        test_open7_caret(w);
        test_open8_21_listview(w);
        test_open9_progress(w);
        test_open20_accel();
        test_open22_trackbar(w);
        test_open28_setwindowrgn(w);
        DestroyWindow(w);
    }

    if (!fails) printf("TEST_S122_U32_COMCTL_1440 OK\n");
    return fails ? 1 : 0;
}
