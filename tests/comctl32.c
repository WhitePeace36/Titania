/* comctl32: control class registration, subclass chains, image lists, ordinal exports. */
#include <stdio.h>
#include <windows.h>
#include <commctrl.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

static char order[8]; static int norder;
static LRESULT CALLBACK base_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_USER + 1) { order[norder++] = 'B'; return 100 + (LRESULT)w; }
    return DefWindowProcW(h, m, w, l);
}
static LRESULT CALLBACK sub1(HWND h, UINT m, WPARAM w, LPARAM l, UINT_PTR id, DWORD_PTR ref)
{
    if (m == WM_USER + 1) { order[norder++] = '1'; if (id != 1 || ref != 11) return -1; return DefSubclassProc(h, m, w + 1, l); }
    return DefSubclassProc(h, m, w, l);
}
static LRESULT CALLBACK sub2(HWND h, UINT m, WPARAM w, LPARAM l, UINT_PTR id, DWORD_PTR ref)
{
    if (m == WM_USER + 1) { order[norder++] = '2'; if (id != 2 || ref != 22) return -1; return DefSubclassProc(h, m, w + 10, l); }
    return DefSubclassProc(h, m, w, l);
}

int main(void)
{
    INITCOMMONCONTROLSEX icc = { sizeof icc, ICC_WIN95_CLASSES | ICC_STANDARD_CLASSES };
    CHECK(InitCommonControlsEx(&icc));
    HWND lv = CreateWindowExW(0, WC_LISTVIEWW, L"", WS_CHILD, 0, 0, 100, 100, HWND_MESSAGE, NULL, NULL, NULL);
    CHECK(lv != NULL);   /* the class exists */
    if (lv) DestroyWindow(lv);

    /* subclass chain: the last added runs first, DefSubclassProc walks down to the window proc */
    WNDCLASSW wc = { 0 }; wc.lpfnWndProc = base_proc; wc.lpszClassName = L"TitaniaSubclassTest";
    CHECK(RegisterClassW(&wc));
    HWND w = CreateWindowExW(0, L"TitaniaSubclassTest", L"", 0, 0, 0, 10, 10, HWND_MESSAGE, NULL, NULL, NULL);
    CHECK(w != NULL);
    CHECK(SetWindowSubclass(w, sub1, 1, 11) && SetWindowSubclass(w, sub2, 2, 22));
    LRESULT r = SendMessageW(w, WM_USER + 1, 0, 0);
    CHECK(r == 111 && norder == 3 && order[0] == '2' && order[1] == '1' && order[2] == 'B');
    DWORD_PTR ref = 0;
    CHECK(GetWindowSubclass(w, sub2, 2, &ref) && ref == 22);
    CHECK(!GetWindowSubclass(w, sub2, 7, &ref));
    CHECK(SetWindowSubclass(w, sub1, 1, 11));   /* same proc and id: an update, not a second entry */
    CHECK(RemoveWindowSubclass(w, sub2, 2) && !RemoveWindowSubclass(w, sub2, 2));
    norder = 0;
    CHECK(SendMessageW(w, WM_USER + 1, 5, 0) == 106 && norder == 2 && order[0] == '1');
    CHECK(RemoveWindowSubclass(w, sub1, 1));
    norder = 0;
    CHECK(SendMessageW(w, WM_USER + 1, 5, 0) == 105 && norder == 1);   /* the original proc is back */
    DestroyWindow(w);

    /* image lists */
    HIMAGELIST il = ImageList_Create(16, 16, ILC_COLOR32 | ILC_MASK, 2, 2);
    CHECK(il != NULL);
    HICON icon = LoadIconW(NULL, (LPCWSTR)IDI_APPLICATION);
    CHECK(ImageList_ReplaceIcon(il, -1, icon) == 0 && ImageList_ReplaceIcon(il, -1, icon) == 1);
    CHECK(ImageList_GetImageCount(il) == 2);
    int cx = 0, cy = 0;
    CHECK(ImageList_GetIconSize(il, &cx, &cy) && cx == 16 && cy == 16);
    HICON got = ImageList_GetIcon(il, 1, ILD_NORMAL);
    CHECK(got != NULL);
    if (got) DestroyIcon(got);
    CHECK(ImageList_Remove(il, 0) && ImageList_GetImageCount(il) == 1);
    CHECK(ImageList_Remove(il, -1) && ImageList_GetImageCount(il) == 0);
    CHECK(ImageList_Destroy(il));

    /* ordinal-only imports resolve */
    HMODULE cc = GetModuleHandleW(L"comctl32.dll");
    if (!cc) cc = LoadLibraryW(L"comctl32.dll");
    CHECK(GetProcAddress(cc, (LPCSTR)410) && GetProcAddress(cc, (LPCSTR)410) == GetProcAddress(cc, "SetWindowSubclass") && GetProcAddress(cc, (LPCSTR)413) != NULL);
    CHECK(GetProcAddress(cc, (LPCSTR)345) != NULL);   /* TaskDialogIndirect */

    if (!fails) printf("COMCTL32 OK\n");
    return fails;
}
