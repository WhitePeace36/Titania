/*
 * Regression tests for Wine conformance crashes in user32, gdi32, and win32u (610):
 *  - PEB->GdiSharedHandleTable (gdi32:gdiobj) & 64-bit GDI handle upper-32-bit ignore
 *  - NtUserBuildHwndList (win32u:win32u): HWND_BOTTOM sentinel, children=FALSE/TRUE, invalid handles
 *  - OpenGL GL_DEVICE_LUID_EXT / GL_DEVICE_NODE_MASK_EXT guard against Mesa NULL crash (win32u:d3dkmt)
 *  - CharPrevA/ExA/W/ExW & CharNextA NULL/wild-start handling (user32:wsprintf)
 *  - GdiConvertToDevmodeW partial dmSize (gdi32:dc)
 *  - DrawTextExW/A bad HDC + wild pointers & DRAWTEXTPARAMS cbSize (user32:text)
 *  - GCLP_MENUNAME cross-A/W (user32:class)
 *  - GetMenuItemInfo MIIM_TYPE on MIIM_BITMAP item (user32:menu)
 *  - Static control window extra slot 0 protection (user32:static)
 *  - WS_EX_MDICHILD CREATESTRUCT::lpCreateParams -> MDICREATESTRUCT (user32:win)
 *  - GetFontRealizationInfo / GetFontFileInfo / GetFontFileData / NtGdiGetFontFileData (gdi32:font)
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winternl.h>
#include <GL/gl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        fails++; \
    } \
} while (0)

typedef struct {
    UINT64 Object;
    USHORT ProcessId;
    USHORT LockCount;
    USHORT Unique;
    UCHAR  Type;
    UCHAR  Flags;
    UINT64 UserPointer;
} TEST_GDI_ENTRY;

static TEST_GDI_ENTRY *get_gdi_shared_table(void)
{
    BYTE *peb = NULL;
#ifdef _WIN64
    __asm__ __volatile__("movq %%gs:0x60, %0" : "=r"(peb));
    return *(TEST_GDI_ENTRY **)(peb + 0x0F8);
#else
    __asm__ __volatile__("movl %%fs:0x30, %0" : "=r"(peb));
    return *(TEST_GDI_ENTRY **)(peb + 0x094);
#endif
}

static void test_gdi_shared_table(void)
{
    TEST_GDI_ENTRY *tbl = get_gdi_shared_table();
    CHECK(tbl != NULL, "PEB->GdiSharedHandleTable is NULL");
    if (!tbl) return;

    HRGN rgn = CreateRectRgn(10, 10, 20, 20);
    CHECK(rgn != NULL, "CreateRectRgn failed");
    UINT32 h = (UINT32)(uintptr_t)rgn;
    TEST_GDI_ENTRY *e = &tbl[h & 0xFFFFu];
    CHECK(e->Object >= 0xFFFFF90000000000ull, "region Object=%#llx not synthetic kernel token", (unsigned long long)e->Object);
    CHECK(e->Unique == (USHORT)(h >> 16), "region Unique=%04x expected %04x", e->Unique, h >> 16);
    CHECK((e->Unique & 0x7Fu) == 0x04u, "region ExtType=%02x expected 04", e->Unique & 0x7Fu);
    CHECK((e->Unique & 0x80u) == 0u, "region StockFlag set");
    CHECK(e->Type == 0x04u, "region Type=%02x expected 04", e->Type);
    CHECK(e->ProcessId == (USHORT)GetCurrentProcessId(), "region ProcessId=%u expected %lu",
          e->ProcessId, (unsigned long)GetCurrentProcessId());
    CHECK((e->LockCount >> 1) == 0, "region Count=%u", e->LockCount >> 1);
    CHECK((e->Unique >> 8) <= 127u, "region Gen=%u", e->Unique >> 8);
    DeleteObject(rgn);
    CHECK(e->Unique == (USHORT)(h >> 16) && e->Object >= 0xFFFFF90000000000ull, "deleted region entry cleared");

    /* M2 + H3: GdiQueryTable matches PEB->GdiSharedHandleTable; GdiFixUpHandle handles new layout */
    HMODULE gdi = GetModuleHandleA("gdi32.dll");
    typedef void *(WINAPI *pGdiQueryTable_t)(void);
    typedef HGDIOBJ (WINAPI *pGdiFixUpHandle_t)(HGDIOBJ);
    pGdiQueryTable_t pQueryTbl = (pGdiQueryTable_t)(void *)GetProcAddress(gdi, "GdiQueryTable");
    pGdiFixUpHandle_t pFixUp = (pGdiFixUpHandle_t)(void *)GetProcAddress(gdi, "GdiFixUpHandle");
    if (pQueryTbl) CHECK(pQueryTbl() == tbl, "GdiQueryTable != PEB->GdiSharedHandleTable");

    HGDIOBJ sb = GetStockObject(WHITE_BRUSH);
    UINT32 hs = (UINT32)(uintptr_t)sb;
    TEST_GDI_ENTRY *es = &tbl[hs & 0xFFFFu];
    CHECK(es->Unique == (USHORT)(hs >> 16), "stock brush Unique mismatch");
    CHECK((es->Unique & 0x7Fu) == 0x10u, "stock brush ExtType=%02x", es->Unique & 0x7Fu);
    CHECK((es->Unique & 0x80u) != 0u, "stock brush StockFlag not set");
    CHECK(es->Type == 0x10u, "stock brush Type=%02x", es->Type);
    CHECK(es->ProcessId == 0u, "stock brush ProcessId=%u expected 0", es->ProcessId);

    HDC mdc = CreateCompatibleDC(NULL);
    UINT32 hm = (UINT32)(uintptr_t)mdc;
    TEST_GDI_ENTRY *em = &tbl[hm & 0xFFFFu];
    CHECK(em->Unique == (USHORT)(hm >> 16), "memdc Unique mismatch");
    CHECK((em->Unique & 0x7Fu) == 0x01u, "memdc ExtType=%02x", em->Unique & 0x7Fu);
    if (pFixUp) {
        CHECK(pFixUp((HGDIOBJ)(uintptr_t)(hm & 0xFFFFu)) == mdc, "GdiFixUpHandle(mdc index)");
        CHECK(pFixUp((HGDIOBJ)(uintptr_t)(hm & 0x7FFFFFu)) == mdc, "GdiFixUpHandle(mdc index+ext)");
        CHECK(pFixUp((HGDIOBJ)(uintptr_t)((hm & 0xFFFFu) | (0x10u << 16))) == NULL, "GdiFixUpHandle wrong ext");
        CHECK(pFixUp((HGDIOBJ)(uintptr_t)((hm & 0xFFFFu) | (1u << 23))) == NULL, "GdiFixUpHandle non-stock with stock bit");
        CHECK(pFixUp((HGDIOBJ)(uintptr_t)(hs & 0xFFFFFFu)) == sb, "GdiFixUpHandle(stock index+ext+stock)");
    }

#ifdef _WIN64
    HRGN rgn64 = CreateRectRgn(0, 0, 5, 5);
    HRGN hi = (HRGN)((ULONG_PTR)rgn64 | ((ULONG_PTR)0xDEADBEEFu << 32));
    CHECK(GetObjectType(hi) == OBJ_REGION, "GetObjectType(hi) == %lu", (unsigned long)GetObjectType(hi));
    if (pFixUp) {
        CHECK(pFixUp(hi) == rgn64, "GdiFixUpHandle(hi) did not canonicalize");
        CHECK(pFixUp((HGDIOBJ)(((ULONG_PTR)rgn64 & 0x7FFFFFu) | ((ULONG_PTR)0xCAFEBABEu << 32))) == rgn64,
              "GdiFixUpHandle(hi truncated) failed");
    }
    CHECK(DeleteObject(hi), "DeleteObject(hi) failed");

    /* M1: SelectObject / SelectPalette must store canonical handles (upper 32 bits cleared) */
    HBRUSH br64 = CreateSolidBrush(RGB(1, 2, 3));
    HBRUSH br_hi = (HBRUSH)((ULONG_PTR)br64 | ((ULONG_PTR)0xDEADBEEFu << 32));
    HGDIOBJ old_br = SelectObject(mdc, br_hi);
    CHECK(old_br != NULL, "SelectObject(hi brush) failed");
    CHECK(GetCurrentObject(mdc, OBJ_BRUSH) == br64, "GetCurrentObject(OBJ_BRUSH) leaked upper 32 bits");
    if (old_br) SelectObject(mdc, old_br);
    DeleteObject(br_hi);

    LOGPALETTE lp = { 0x300, 1, {{ 0, 0, 0, 0 }} };
    HPALETTE pal64 = CreatePalette(&lp);
    if (pal64) {
        HPALETTE pal_hi = (HPALETTE)((ULONG_PTR)pal64 | ((ULONG_PTR)0xCAFEBABEu << 32));
        HPALETTE old_pal = SelectPalette(mdc, pal_hi, FALSE);
        CHECK(old_pal != NULL, "SelectPalette(hi pal) failed");
        CHECK(GetCurrentObject(mdc, OBJ_PAL) == pal64, "GetCurrentObject(OBJ_PAL) leaked upper 32 bits");
        if (old_pal) SelectPalette(mdc, old_pal, FALSE);
        DeleteObject(pal_hi);
    }
#endif
    DeleteDC(mdc);
}

typedef NTSTATUS (WINAPI *pNtUserBuildHwndList_t)(HANDLE, HWND, BOOLEAN, BOOLEAN, ULONG, ULONG, HWND *, ULONG *);

static void test_ntuser_build_hwnd_list(void)
{
    HMODULE w32u = LoadLibraryA("win32u.dll");
    pNtUserBuildHwndList_t pBuild = w32u ? (pNtUserBuildHwndList_t)(void *)GetProcAddress(w32u, "NtUserBuildHwndList") : NULL;
    CHECK(pBuild != NULL, "NtUserBuildHwndList not found");
    if (!pBuild) return;

    HWND buf[128];
    ULONG size = 0xdeadbeef;
    NTSTATUS st = pBuild(NULL, NULL, FALSE, FALSE, GetCurrentThreadId(), 128, buf, &size);
    CHECK(st == 0 && size >= 1 && buf[size - 1] == HWND_BOTTOM,
          "empty thread list st=%08lx size=%lu last=%p", (unsigned long)st, (unsigned long)size,
          size >= 1 && size <= 128 ? (void *)buf[size - 1] : NULL);

    HWND parent = CreateWindowExA(0, "static", "p", WS_POPUP, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
    HWND child1 = CreateWindowExA(0, "static", "c1", WS_CHILD, 0, 0, 5, 5, parent, NULL, NULL, NULL);
    HWND child2 = CreateWindowExA(0, "static", "c2", WS_CHILD, 0, 0, 5, 5, parent, NULL, NULL, NULL);
    HWND gchild = CreateWindowExA(0, "static", "gc", WS_CHILD, 0, 0, 2, 2, child1, NULL, NULL, NULL);
    CHECK(parent && child1 && child2 && gchild, "CreateWindowExA failed");

    /* children == TRUE: depth-first descendants + HWND_BOTTOM */
    size = 0xdeadbeef;
    st = pBuild(NULL, parent, TRUE, FALSE, 0, 128, buf, &size);
    CHECK(st == 0 && size == 4 && buf[0] == child1 && buf[1] == gchild && buf[2] == child2 && buf[3] == HWND_BOTTOM,
          "parent children=TRUE st=%08lx size=%lu", (unsigned long)st, (unsigned long)size);

    /* children == FALSE on child1: [child1, child2, HWND_BOTTOM] */
    size = 0xdeadbeef;
    st = pBuild(NULL, child1, FALSE, FALSE, 0, 128, buf, &size);
    CHECK(st == 0 && size == 3 && buf[0] == child1 && buf[1] == child2 && buf[2] == HWND_BOTTOM,
          "child1 children=FALSE st=%08lx size=%lu", (unsigned long)st, (unsigned long)size);

    /* children == FALSE on grandchild (was size==0 -> buf[0xffffffff] crash!) */
    size = 0xdeadbeef;
    st = pBuild(NULL, gchild, FALSE, FALSE, 0, 128, buf, &size);
    CHECK(st == 0 && size == 2 && buf[0] == gchild && buf[1] == HWND_BOTTOM,
          "gchild children=FALSE st=%08lx size=%lu", (unsigned long)st, (unsigned long)size);

    /* children == TRUE on leaf grandchild: [HWND_BOTTOM] */
    size = 0xdeadbeef;
    st = pBuild(NULL, gchild, TRUE, FALSE, 0, 128, buf, &size);
    CHECK(st == 0 && size == 1 && buf[0] == HWND_BOTTOM,
          "gchild children=TRUE st=%08lx size=%lu", (unsigned long)st, (unsigned long)size);

    /* STATUS_BUFFER_TOO_SMALL does not overwrite buf[0] */
    memset(buf, 0xcc, sizeof(buf));
    size = 0xdeadbeef;
    st = pBuild(NULL, parent, TRUE, FALSE, 0, 2, buf, &size);
    CHECK((ULONG)st == 0xC0000023u && size == 4 && (UINT32)(uintptr_t)buf[0] == 0xccccccccu,
          "too-small st=%08lx size=%lu buf0=%p", (unsigned long)st, (unsigned long)size, (void *)buf[0]);

    /* Invalid desktop / parent / tid return STATUS_INVALID_HANDLE without modifying *needed */
    size = 0xdeadbeef;
    st = pBuild((HANDLE)(uintptr_t)0xdeadbeef, NULL, FALSE, FALSE, 0, 128, buf, &size);
    CHECK((ULONG)st == 0xC0000008u && size == 0xdeadbeef, "bad desktop st=%08lx size=%lx", (unsigned long)st, (unsigned long)size);

    size = 0xdeadbeef;
    st = pBuild(NULL, (HWND)(uintptr_t)0xdeadbeef, FALSE, FALSE, 0, 128, buf, &size);
    CHECK((ULONG)st == 0xC0000008u && size == 0xdeadbeef, "bad parent st=%08lx size=%lx", (unsigned long)st, (unsigned long)size);

    size = 0xdeadbeef;
    st = pBuild(NULL, NULL, FALSE, FALSE, 0xdeadbeef, 128, buf, &size);
    CHECK((ULONG)st == 0xC0000008u && size == 0xdeadbeef, "bad tid st=%08lx size=%lx", (unsigned long)st, (unsigned long)size);

    DestroyWindow(parent);
}

static void test_opengl_win32_device_enums(void)
{
    HWND hwnd = CreateWindowExA(0, "static", "", WS_POPUP, 0, 0, 16, 16, NULL, NULL, NULL, NULL);
    HDC hdc = GetDC(hwnd);
    PIXELFORMATDESCRIPTOR pfd = { sizeof(pfd), 1, PFD_DRAW_TO_WINDOW | PFD_SUPPORT_OPENGL, PFD_TYPE_RGBA, 24 };
    int fmt = ChoosePixelFormat(hdc, &pfd);
    if (fmt && SetPixelFormat(hdc, fmt, &pfd)) {
        HGLRC rc = wglCreateContext(hdc);
        if (rc && wglMakeCurrent(hdc, rc)) {
            const char *ext = (const char *)glGetString(GL_EXTENSIONS);
            BOOL has_win32 = ext && (strstr(ext, "GL_EXT_memory_object_win32") || strstr(ext, "GL_EXT_semaphore_win32"));
            while (glGetError() != GL_NO_ERROR) {}
            GLint iv = 0;
            glGetIntegerv(0x959Au /* GL_DEVICE_NODE_MASK_EXT */, &iv);
            GLenum err = glGetError();
            if (!has_win32) CHECK(err == GL_INVALID_ENUM, "glGetIntegerv(NODE_MASK) err=%#x", err);

            GLboolean bv = 0;
            glGetBooleanv(0x959Au, &bv);
            err = glGetError();
            if (!has_win32) CHECK(err == GL_INVALID_ENUM, "glGetBooleanv(NODE_MASK) err=%#x", err);

            typedef void (WINAPI *pglGetUnsignedBytevEXT_t)(GLenum, GLubyte *);
            pglGetUnsignedBytevEXT_t pGetUB = (pglGetUnsignedBytevEXT_t)(void *)wglGetProcAddress("glGetUnsignedBytevEXT");
            if (pGetUB) {
                GLubyte luid[8] = {0};
                pGetUB(0x9599u /* GL_DEVICE_LUID_EXT */, luid);
                err = glGetError();
                if (!has_win32) CHECK(err == GL_INVALID_ENUM, "glGetUnsignedBytevEXT(LUID) err=%#x", err);
            }
            wglMakeCurrent(NULL, NULL);
        }
        if (rc) wglDeleteContext(rc);
    }
    ReleaseDC(hwnd, hdc);
    DestroyWindow(hwnd);
}

static void test_charprev_charnext(void)
{
    const char *s = "foobar";
    CHECK(CharPrevA(s, s + 5) == s + 4, "CharPrevA normal");
    CHECK(CharPrevA(s + 1, s) == s, "CharPrevA cur<start");
    CHECK(CharPrevA(s, NULL) == NULL, "CharPrevA cur==NULL");
    CHECK(CharPrevA(NULL, s + 5) == s + 4, "CharPrevA start==NULL");
    CHECK(CharPrevA((const char *)1, s + 5) == s + 4, "CharPrevA wild start");
    CHECK(CharPrevExA(0, (const char *)1, s + 5, 0) == s + 4, "CharPrevExA wild start");
    CHECK(CharNextA(NULL) == NULL, "CharNextA(NULL)");

    const WCHAR *ws = L"foobar";
    CHECK(CharNextW(NULL) == NULL, "CharNextW(NULL)");
    CHECK(CharNextW(ws) == ws + 1, "CharNextW normal");
    CHECK(CharNextW(ws + 6) == ws + 6, "CharNextW NUL");
    CHECK(CharPrevW(ws, ws + 5) == ws + 4, "CharPrevW normal");
    CHECK(CharPrevW(ws + 1, ws) == ws, "CharPrevW cur<start");
    CHECK(CharPrevW(ws, NULL) == NULL, "CharPrevW cur==NULL");
    CHECK(CharPrevW(NULL, ws + 5) == ws + 4, "CharPrevW start==NULL");
    CHECK(CharPrevW((const WCHAR *)2, ws + 5) == ws + 4, "CharPrevW wild start");

    typedef LPWSTR (WINAPI *pCharPrevExW_t)(WORD, LPCWSTR, LPCWSTR, DWORD);
    pCharPrevExW_t pPrevExW = (pCharPrevExW_t)(void *)GetProcAddress(GetModuleHandleA("user32.dll"), "CharPrevExW");
    if (pPrevExW) {
        CHECK(pPrevExW(0, ws + 1, ws, 0) == ws, "CharPrevExW cur<start");
        CHECK(pPrevExW(0, ws, NULL, 0) == NULL, "CharPrevExW cur==NULL");
        CHECK(pPrevExW(0, (const WCHAR *)2, ws + 5, 0) == ws + 4, "CharPrevExW wild start");
    }
}

static int mdi_ok = 0;
static LRESULT WINAPI mdi_child_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_NCCREATE) {
        CREATESTRUCTA *cs = (CREATESTRUCTA *)lp;
        MDICREATESTRUCTA *mcs = (MDICREATESTRUCTA *)cs->lpCreateParams;
        if (mcs && mcs->szClass && !strcmp(mcs->szClass, "TestMDIChild610") &&
            mcs->lParam == 0x12345)
            mdi_ok = 1;
    }
    return DefWindowProcA(hwnd, msg, wp, lp);
}

static void test_user_gdi_conformance_regressions(void)
{
    /* GdiConvertToDevmodeW partial dmSize (gdi32:dc) */
    typedef DEVMODEW *(WINAPI *pConvDM_t)(const DEVMODEA *);
    pConvDM_t pConvDM = (pConvDM_t)(void *)GetProcAddress(GetModuleHandleA("gdi32.dll"), "GdiConvertToDevmodeW");
    if (pConvDM) {
        DEVMODEA dmA;
        memset(&dmA, 0, sizeof(dmA));
        dmA.dmSize = FIELD_OFFSET(DEVMODEA, dmFields) + sizeof(dmA.dmFields);
        DEVMODEW *dmW = pConvDM(&dmA);
        CHECK(dmW && dmW->dmSize == FIELD_OFFSET(DEVMODEW, dmFields) + sizeof(dmW->dmFields), "GdiConvertToDevmodeW partial");
        if (dmW) HeapFree(GetProcessHeap(), 0, dmW);
        dmA.dmSize = 0;
        CHECK(pConvDM(&dmA) == NULL, "GdiConvertToDevmodeW dmSize=0");
    }

    /* DrawTextExW/A bad DC + wild pointers (user32:text) */
    RECT rc = { 0, 0, 100, 100 };
    SetLastError(0xdeadbeef);
    CHECK(DrawTextExW((HDC)(uintptr_t)0xdeadbeef, (LPWSTR)(uintptr_t)0xdeadbeef, 100, &rc, 0, NULL) == 0 &&
          GetLastError() == 0xdeadbeef, "DrawTextExW bad DC");
    CHECK(DrawTextExA((HDC)(uintptr_t)0xdeadbeef, NULL, -1, (LPRECT)(uintptr_t)0xdeadbeef, DT_CALCRECT, NULL) == 0,
          "DrawTextExA bad DC");

    /* GCLP_MENUNAME cross-A/W (user32:class) */
    WNDCLASSEXW wcex = { sizeof(wcex) };
    wcex.lpfnWndProc = DefWindowProcW;
    wcex.hInstance = GetModuleHandleW(NULL);
    wcex.lpszClassName = L"ClassMenuName610";
    wcex.lpszMenuName = L"menu610";
    CHECK(RegisterClassExW(&wcex) != 0, "RegisterClassExW");
    HWND hc = CreateWindowExW(0, L"ClassMenuName610", NULL, WS_OVERLAPPED, 0, 0, 10, 10, NULL, NULL, wcex.hInstance, NULL);
    const char *ma = (const char *)GetClassLongPtrA(hc, GCLP_MENUNAME);
    CHECK(ma && !strcmp(ma, "menu610"), "GetClassLongPtrA(GCLP_MENUNAME)");
    DestroyWindow(hc);
    UnregisterClassW(L"ClassMenuName610", wcex.hInstance);

    /* GetMenuItemInfo MIIM_TYPE on MIIM_BITMAP item (user32:menu) */
    HMENU hm = CreateMenu();
    HBITMAP hbm = CreateBitmap(1, 1, 1, 1, NULL);
    MENUITEMINFOA mii = { sizeof(mii) };
    mii.fMask = MIIM_BITMAP;
    mii.hbmpItem = hbm;
    CHECK(InsertMenuItemA(hm, 0, TRUE, &mii), "InsertMenuItemA MIIM_BITMAP");
    memset(&mii, 0xcc, sizeof(mii));
    mii.cbSize = sizeof(mii);
    mii.fMask = MIIM_TYPE;
    mii.dwTypeData = (LPSTR)hbm;
    mii.cch = 80;
    CHECK(GetMenuItemInfoA(hm, 0, TRUE, &mii) && mii.dwTypeData == (LPSTR)hbm && mii.cch == 0,
          "GetMenuItemInfoA MIIM_TYPE on bitmap item");
    DestroyMenu(hm);
    DeleteObject(hbm);

    /* Static window extra slot 0 (user32:static) */
    HWND hs = CreateWindowExA(0, "static", "s", WS_POPUP, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
    SetLastError(0xdeadbeef);
    CHECK(SetWindowLongA(hs, 0, 1) == 0 && GetLastError() == ERROR_INVALID_INDEX, "Static SetWindowLong(0)");
    DestroyWindow(hs);

    /* WS_EX_MDICHILD -> MDICREATESTRUCT (user32:win) */
    WNDCLASSA wcm = { 0 };
    wcm.lpfnWndProc = mdi_child_proc;
    wcm.hInstance = GetModuleHandleA(NULL);
    wcm.lpszClassName = "TestMDIChild610";
    RegisterClassA(&wcm);
    /* only an MDI client takes MDI children (Windows: the desktop or another parent fails) */
    HWND mframe = CreateWindowExA(0, "static", "f", WS_POPUP, 0, 0, 100, 100, NULL, NULL, NULL, NULL);
    CLIENTCREATESTRUCT ccs = { NULL, 100 };
    HWND mclient = CreateWindowExA(0, "MDICLIENT", NULL, WS_CHILD, 0, 0, 100, 100, mframe, NULL, NULL, &ccs);
    CHECK(!CreateWindowExA(WS_EX_MDICHILD, "TestMDIChild610", "t", 0, 0, 0, 50, 50, GetDesktopWindow(), NULL, wcm.hInstance, NULL), "MDI child of the desktop");
    HWND hmdi = CreateWindowExA(WS_EX_MDICHILD, "TestMDIChild610", "t", 0, 0, 0, 50, 50, mclient, NULL, wcm.hInstance, (void *)0x12345);
    CHECK(hmdi && mdi_ok, "WS_EX_MDICHILD MDICREATESTRUCT");
    if (hmdi) DestroyWindow(hmdi);
    DestroyWindow(mframe);
    UnregisterClassA("TestMDIChild610", wcm.hInstance);

    /* GetFontRealizationInfo / GetFontFileInfo / GetFontFileData (gdi32:font) */
    typedef BOOL (WINAPI *pGFRI_t)(HDC, void *);
    typedef BOOL (WINAPI *pGFFI_t)(DWORD, DWORD, void *, SIZE_T, SIZE_T *);
    typedef BOOL (WINAPI *pGFFD_t)(DWORD, DWORD, UINT64, void *, SIZE_T);
    HMODULE gdi = GetModuleHandleA("gdi32.dll");
    pGFRI_t pGfri = (pGFRI_t)(void *)GetProcAddress(gdi, "GetFontRealizationInfo");
    pGFFI_t pGffi = (pGFFI_t)(void *)GetProcAddress(gdi, "GetFontFileInfo");
    pGFFD_t pGffd = (pGFFD_t)(void *)GetProcAddress(gdi, "GetFontFileData");
    if (pGfri && pGffi && pGffd) {
        HDC dc = CreateCompatibleDC(NULL);
        /* M4: direct gdi32 entry points must probe invalid/read-only user pointers without faulting */
        static const DWORD ro_ri[6] = { 24 };
        CHECK(!pGfri(dc, (void *)(uintptr_t)1), "GetFontRealizationInfo(bad ptr) should fail");
        CHECK(!pGfri(dc, (void *)ro_ri), "GetFontRealizationInfo(read-only ptr) should fail");
        SetLastError(0);
        CHECK(!pGffi(0, 0, NULL, 0, (SIZE_T *)(uintptr_t)1) && GetLastError() == ERROR_NOACCESS,
              "GetFontFileInfo(bad needed) err=%lu", (unsigned long)GetLastError());
        struct { DWORD size, flags, cache_num, instance_id, file_count; WORD face_index, simulations; } ri = { sizeof(ri) };
        if (pGfri(dc, &ri) && ri.instance_id) {
            SIZE_T need = 0;
            SetLastError(0);
            CHECK(!pGffi(ri.instance_id, 0, (void *)(uintptr_t)1, 64, &need) && GetLastError() == ERROR_NOACCESS,
                  "GetFontFileInfo(bad info) err=%lu", (unsigned long)GetLastError());
            CHECK(!pGffi(ri.instance_id, 0, NULL, 0, &need) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && need > 16,
                  "GetFontFileInfo size query");
            BYTE *ibuf = (BYTE *)calloc(1, need);
            CHECK(pGffi(ri.instance_id, 0, ibuf, need, NULL), "GetFontFileInfo read");
            UINT64 fsize = *(UINT64 *)(ibuf + 8);
            CHECK(fsize > 0, "GetFontFileInfo fsize=%llu", (unsigned long long)fsize);
            CHECK(!pGffd(ri.instance_id, 0, 0, (void *)(uintptr_t)0xdeadbeef, (SIZE_T)(fsize + 16)) &&
                  GetLastError() == ERROR_INVALID_PARAMETER, "GetFontFileData range before mem");
            free(ibuf);
        }
        DeleteDC(dc);
    }
}

int main(void)
{
    test_gdi_shared_table();
    test_ntuser_build_hwnd_list();
    test_opengl_win32_device_enums();
    test_charprev_charnext();
    test_user_gdi_conformance_regressions();
    if (fails) {
        fprintf(stderr, "USER_GDI_610 FAILED (%d failures)\n", fails);
        return 1;
    }
    printf("USER_GDI_610 OK\n");
    return 0;
}
