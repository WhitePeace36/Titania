/*
 * sweep9_oracle.c — Sweep Pack 9 Deterministic User32 + GDI32 Oracle
 *
 * Compiles identically with MSVC (cl /nologo /O2 /std:c11, x64 & x86) and
 * MinGW GCC (x86_64/i686-w64-mingw32-gcc -O2 -std=c11 -Wall -Wextra -Werror),
 * with zero extra .lib dependencies (all user32/gdi32/msimg32/advapi32 APIs
 * loaded dynamically via LoadLibraryA/GetProcAddress with exact WINAPI ABI).
 *
 * 100% non-destructive, SEH/VEH-guarded, elevated-Admin CI-safe, and 100%
 * deterministic (4-column TSV: key\tstatus_or_ret\taux\tmutated).
 *
 * Sections:
 *   1. User32 Windowing (CreateWindowExW, SetWindowPos, Rects, AdjustWindowRectEx*)
 *   2. User32 Messaging, Properties & Class Lifecycle
 *   3. User32 Menus (Create/Insert/Get/Set/Check/Enable/Remove/Delete/Destroy)
 *   4. GDI32 Regions (Create*, CombineRgn, PtIn/RectIn/Equal/Offset/GetRegionData)
 *   5. GDI32 Memory DCs, DIBs, Pixels, BitBlt, StretchBlt, AlphaBlend, GetDIBits
 *   6. GDI32 GetObjectW / GetObjectType / SelectObject / DeleteObject / Stock
 */
#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#ifndef WINVER
#define WINVER 0x0A00
#endif
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef _MSC_VER
#include <setjmp.h>
#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC diagnostic ignored "-Wclobbered"
#endif
#endif

#define GLE_SENTINEL 0x55AA1234u
#define FILL_BYTE    0xA5u

#define SW_HWND_MESSAGE   ((HWND)(intptr_t)-3)
#define SW_HWND_TOP       ((HWND)(intptr_t)0)
#define SW_HWND_BOTTOM    ((HWND)(intptr_t)1)
#define SW_HWND_TOPMOST   ((HWND)(intptr_t)-1)
#define SW_HWND_NOTOPMOST ((HWND)(intptr_t)-2)
#define SW_BAD_HANDLE     ((void *)(uintptr_t)0xdeadbeefULL)

#ifndef HGDI_ERROR
#define HGDI_ERROR ((HGDIOBJ)(intptr_t)-1)
#endif
#ifndef CLR_INVALID
#define CLR_INVALID 0xFFFFFFFFu
#endif
#ifndef AC_SRC_OVER
#define AC_SRC_OVER  0x00
#endif
#ifndef AC_SRC_ALPHA
#define AC_SRC_ALPHA 0x01
#endif
#ifndef MIIM_STRING
#define MIIM_STRING 0x00000040u
#endif
#ifndef MIIM_FTYPE
#define MIIM_FTYPE 0x00000100u
#endif
#ifndef GA_PARENT
#define GA_PARENT    1u
#define GA_ROOT      2u
#define GA_ROOTOWNER 3u
#endif

/* Fixed-layout helper structs for palette & DIB headers. */
typedef struct _SW_BMI256 {
    BITMAPINFOHEADER bmiHeader;
    RGBQUAD          bmiColors[256];
} SW_BMI256;

typedef struct _SW_LOGPAL4 {
    WORD         palVersion;
    WORD         palNumEntries;
    PALETTEENTRY palPalEntry[4];
} SW_LOGPAL4;

_Static_assert(sizeof(BITMAPINFOHEADER) == 40u, "BITMAPINFOHEADER ABI size");
_Static_assert(sizeof(BLENDFUNCTION) == 4u, "BLENDFUNCTION ABI size");
_Static_assert(sizeof(RGNDATAHEADER) == 32u, "RGNDATAHEADER ABI size");
_Static_assert(sizeof(SW_LOGPAL4) == 20u, "SW_LOGPAL4 ABI size");
_Static_assert(sizeof(MENUITEMINFOW) == (sizeof(void *) == 8 ? 80u : 48u), "MENUITEMINFOW ABI size");
_Static_assert(sizeof(BITMAP) == (sizeof(void *) == 8 ? 32u : 24u), "BITMAP ABI size");
_Static_assert(sizeof(DIBSECTION) == (sizeof(void *) == 8 ? 104u : 84u), "DIBSECTION ABI size");

/* =========================================================================
 * Dynamic loader, SEH/VEH guard, 4-column TSV emitter, privilege dropper
 * ========================================================================= */
static void *gpa(const char *dll, const char *fn)
{
    HMODULE m = GetModuleHandleA(dll);
    if (!m) m = LoadLibraryA(dll);
    if (!m) return NULL;
    return (void *)(uintptr_t)GetProcAddress(m, fn);
}

#ifndef _MSC_VER
static volatile int   g_veh_armed = 0;
static jmp_buf        g_veh_jmp;
static volatile DWORD g_veh_code = 0;

static LONG CALLBACK sweep9_veh(EXCEPTION_POINTERS *ep)
{
    if (g_veh_armed) {
        DWORD c = ep->ExceptionRecord->ExceptionCode;
        if (c != 0x40010006u && c != 0x4001000Au && c != 0x406D1388u &&
            c != EXCEPTION_STACK_OVERFLOW) {
            g_veh_armed = 0;
            g_veh_code = c;
            longjmp(g_veh_jmp, 1);
        }
    }
    return EXCEPTION_CONTINUE_SEARCH;
}
#endif

#ifdef _MSC_VER
#define SW_TRY_BEGIN() do { int _exc = 0; DWORD _exc_code = 0; __try {
#define SW_TRY_END()   } __except (EXCEPTION_EXECUTE_HANDLER) { _exc = 1; _exc_code = GetExceptionCode(); }
#define SW_TRY_DONE()  } while (0)
#else
#define SW_TRY_BEGIN() do { volatile int _exc = 0; volatile DWORD _exc_code = 0; if (setjmp(g_veh_jmp) == 0) { g_veh_armed = 1;
#define SW_TRY_END()   g_veh_armed = 0; } else { _exc = 1; _exc_code = g_veh_code; }
#define SW_TRY_DONE()  } while (0)
#endif

static int buf_mutated(const unsigned char *buf, size_t len, unsigned char fill)
{
    if (!buf || !len) return 0;
    for (size_t i = 0; i < len; i++) {
        if (buf[i] != fill) return 1;
    }
    return 0;
}

static void fmt_gle(char *dst, size_t cap, DWORD gle)
{
    if (gle == GLE_SENTINEL) snprintf(dst, cap, "UNCHANGED");
    else snprintf(dst, cap, "%lu", (unsigned long)gle);
}

/* Strict 4-column TSV: key \t status_or_ret \t aux \t mutated */
static void emit4(const char *key, int exc, DWORD exc_code,
                  const char *ret_s, const char *aux_s, const char *mut_s)
{
    if (exc) {
        printf("%s\tEXC:0x%08lx\t-\t-\n", key, (unsigned long)exc_code);
    } else {
        printf("%s\t%s\t%s\t%s\n",
               key,
               (ret_s && ret_s[0]) ? ret_s : "-",
               (aux_s && aux_s[0]) ? aux_s : "-",
               (mut_s && mut_s[0]) ? mut_s : "-");
    }
}

static void disable_dangerous_privileges(void)
{
    typedef BOOL (WINAPI *fn_OPT)(HANDLE, DWORD, PHANDLE);
    typedef BOOL (WINAPI *fn_LPV)(LPCWSTR, LPCWSTR, PLUID);
    typedef BOOL (WINAPI *fn_ATP)(HANDLE, BOOL, PTOKEN_PRIVILEGES, DWORD, PTOKEN_PRIVILEGES, PDWORD);
    static const WCHAR *const privs[] = {
        L"SeDebugPrivilege", L"SeSystemEnvironmentPrivilege", L"SeSystemtimePrivilege",
        L"SeLoadDriverPrivilege", L"SeShutdownPrivilege", L"SeTcbPrivilege",
        L"SeIncreaseBasePriorityPrivilege", L"SeProfileSingleProcessPrivilege",
        L"SeIncreaseQuotaPrivilege", L"SeSystemProfilePrivilege", L"SeSecurityPrivilege",
        L"SeTakeOwnershipPrivilege", L"SeManageVolumePrivilege", L"SeBackupPrivilege",
        L"SeRestorePrivilege", L"SeTimeZonePrivilege", L"SeRemoteShutdownPrivilege",
        L"SeAuditPrivilege", L"SeImpersonatePrivilege", L"SeAssignPrimaryTokenPrivilege",
        L"SeCreateTokenPrivilege", L"SeIncreaseWorkingSetPrivilege", L"SeLockMemoryPrivilege"
    };
    fn_OPT pOPT = (fn_OPT)gpa("advapi32.dll", "OpenProcessToken");
    fn_LPV pLPV = (fn_LPV)gpa("advapi32.dll", "LookupPrivilegeValueW");
    fn_ATP pATP = (fn_ATP)gpa("advapi32.dll", "AdjustTokenPrivileges");
    HANDLE tok = NULL;
    if (!pOPT || !pLPV || !pATP) return;
    if (!pOPT(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &tok)) return;
    for (size_t i = 0; i < sizeof(privs) / sizeof(privs[0]); i++) {
        TOKEN_PRIVILEGES tp;
        memset(&tp, 0, sizeof(tp));
        if (pLPV(NULL, privs[i], &tp.Privileges[0].Luid)) {
            tp.PrivilegeCount = 1;
            tp.Privileges[0].Attributes = 0;
            pATP(tok, FALSE, &tp, sizeof(tp), NULL, NULL);
        }
    }
    CloseHandle(tok);
}

/* =========================================================================
 * Dynamic API tables (exact WINAPI calling conventions for x86 & x64)
 * ========================================================================= */
typedef ATOM      (WINAPI *pfn_RegisterClassExW)(const WNDCLASSEXW *);
typedef BOOL      (WINAPI *pfn_GetClassInfoExW)(HINSTANCE, LPCWSTR, LPWNDCLASSEXW);
typedef BOOL      (WINAPI *pfn_UnregisterClassW)(LPCWSTR, HINSTANCE);
typedef LRESULT   (WINAPI *pfn_DefWindowProcW)(HWND, UINT, WPARAM, LPARAM);
typedef HWND      (WINAPI *pfn_CreateWindowExW)(DWORD, LPCWSTR, LPCWSTR, DWORD, int, int, int, int, HWND, HMENU, HINSTANCE, LPVOID);
typedef BOOL      (WINAPI *pfn_DestroyWindow)(HWND);
typedef BOOL      (WINAPI *pfn_SetWindowPos)(HWND, HWND, int, int, int, int, UINT);
typedef BOOL      (WINAPI *pfn_GetWindowRect)(HWND, LPRECT);
typedef BOOL      (WINAPI *pfn_GetClientRect)(HWND, LPRECT);
typedef LONG_PTR  (WINAPI *pfn_GetWindowLongPtrW)(HWND, int);
typedef BOOL      (WINAPI *pfn_IsWindow)(HWND);
typedef BOOL      (WINAPI *pfn_IsWindowVisible)(HWND);
typedef BOOL      (WINAPI *pfn_IsWindowEnabled)(HWND);
typedef BOOL      (WINAPI *pfn_IsChild)(HWND, HWND);
typedef HWND      (WINAPI *pfn_GetParent)(HWND);
typedef HWND      (WINAPI *pfn_GetAncestor)(HWND, UINT);
typedef HWND      (WINAPI *pfn_GetDesktopWindow)(void);
typedef BOOL      (WINAPI *pfn_AdjustWindowRectEx)(LPRECT, DWORD, BOOL, DWORD);
typedef BOOL      (WINAPI *pfn_AdjustWindowRectExForDpi)(LPRECT, DWORD, BOOL, DWORD, UINT);
typedef BOOL      (WINAPI *pfn_PostMessageW)(HWND, UINT, WPARAM, LPARAM);
typedef BOOL      (WINAPI *pfn_PeekMessageW)(LPMSG, HWND, UINT, UINT, UINT);
typedef LRESULT   (WINAPI *pfn_SendMessageW)(HWND, UINT, WPARAM, LPARAM);
typedef LRESULT   (WINAPI *pfn_SendMessageTimeoutW)(HWND, UINT, WPARAM, LPARAM, UINT, UINT, PDWORD_PTR);
typedef BOOL      (WINAPI *pfn_SetPropW)(HWND, LPCWSTR, HANDLE);
typedef HANDLE    (WINAPI *pfn_GetPropW)(HWND, LPCWSTR);
typedef HANDLE    (WINAPI *pfn_RemovePropW)(HWND, LPCWSTR);
typedef HMENU     (WINAPI *pfn_CreateMenu)(void);
typedef HMENU     (WINAPI *pfn_CreatePopupMenu)(void);
typedef BOOL      (WINAPI *pfn_InsertMenuItemW)(HMENU, UINT, BOOL, LPCMENUITEMINFOW);
typedef int       (WINAPI *pfn_GetMenuItemCount)(HMENU);
typedef BOOL      (WINAPI *pfn_GetMenuItemInfoW)(HMENU, UINT, BOOL, LPMENUITEMINFOW);
typedef BOOL      (WINAPI *pfn_SetMenuItemInfoW)(HMENU, UINT, BOOL, LPCMENUITEMINFOW);
typedef DWORD     (WINAPI *pfn_CheckMenuItem)(HMENU, UINT, UINT);
typedef BOOL      (WINAPI *pfn_EnableMenuItem)(HMENU, UINT, UINT);
typedef BOOL      (WINAPI *pfn_DeleteMenu)(HMENU, UINT, UINT);
typedef BOOL      (WINAPI *pfn_RemoveMenu)(HMENU, UINT, UINT);
typedef BOOL      (WINAPI *pfn_DestroyMenu)(HMENU);

typedef HRGN      (WINAPI *pfn_CreateRectRgn)(int, int, int, int);
typedef HRGN      (WINAPI *pfn_CreateEllipticRgn)(int, int, int, int);
typedef HRGN      (WINAPI *pfn_CreateRoundRectRgn)(int, int, int, int, int, int);
typedef HRGN      (WINAPI *pfn_CreatePolygonRgn)(const POINT *, int, int);
typedef int       (WINAPI *pfn_CombineRgn)(HRGN, HRGN, HRGN, int);
typedef int       (WINAPI *pfn_GetRgnBox)(HRGN, LPRECT);
typedef BOOL      (WINAPI *pfn_PtInRegion)(HRGN, int, int);
typedef BOOL      (WINAPI *pfn_RectInRegion)(HRGN, const RECT *);
typedef BOOL      (WINAPI *pfn_EqualRgn)(HRGN, HRGN);
typedef int       (WINAPI *pfn_OffsetRgn)(HRGN, int, int);
typedef DWORD     (WINAPI *pfn_GetRegionData)(HRGN, DWORD, LPRGNDATA);
typedef HDC       (WINAPI *pfn_CreateCompatibleDC)(HDC);
typedef BOOL      (WINAPI *pfn_DeleteDC)(HDC);
typedef int       (WINAPI *pfn_SaveDC)(HDC);
typedef BOOL      (WINAPI *pfn_RestoreDC)(HDC, int);
typedef int       (WINAPI *pfn_SetMapMode)(HDC, int);
typedef int       (WINAPI *pfn_GetMapMode)(HDC);
typedef int       (WINAPI *pfn_SetBkMode)(HDC, int);
typedef int       (WINAPI *pfn_GetBkMode)(HDC);
typedef int       (WINAPI *pfn_SetROP2)(HDC, int);
typedef int       (WINAPI *pfn_GetROP2)(HDC);
typedef int       (WINAPI *pfn_SetStretchBltMode)(HDC, int);
typedef int       (WINAPI *pfn_GetStretchBltMode)(HDC);
typedef int       (WINAPI *pfn_SelectClipRgn)(HDC, HRGN);
typedef int       (WINAPI *pfn_GetClipBox)(HDC, LPRECT);
typedef HBITMAP   (WINAPI *pfn_CreateDIBSection)(HDC, const BITMAPINFO *, UINT, VOID **, HANDLE, DWORD);
typedef COLORREF  (WINAPI *pfn_SetPixel)(HDC, int, int, COLORREF);
typedef COLORREF  (WINAPI *pfn_GetPixel)(HDC, int, int);
typedef BOOL      (WINAPI *pfn_BitBlt)(HDC, int, int, int, int, HDC, int, int, DWORD);
typedef BOOL      (WINAPI *pfn_StretchBlt)(HDC, int, int, int, int, HDC, int, int, int, int, DWORD);
typedef int       (WINAPI *pfn_GetDIBits)(HDC, HBITMAP, UINT, UINT, LPVOID, LPBITMAPINFO, UINT);
typedef BOOL      (WINAPI *pfn_AlphaBlend)(HDC, int, int, int, int, HDC, int, int, int, int, BLENDFUNCTION);
typedef HPEN      (WINAPI *pfn_CreatePen)(int, int, COLORREF);
typedef HPEN      (WINAPI *pfn_ExtCreatePen)(DWORD, DWORD, const LOGBRUSH *, DWORD, const DWORD *);
typedef HBRUSH    (WINAPI *pfn_CreateSolidBrush)(COLORREF);
typedef HBRUSH    (WINAPI *pfn_CreateHatchBrush)(int, COLORREF);
typedef HBITMAP   (WINAPI *pfn_CreateBitmap)(int, int, UINT, UINT, const VOID *);
typedef HBITMAP   (WINAPI *pfn_CreateCompatibleBitmap)(HDC, int, int);
typedef HFONT     (WINAPI *pfn_CreateFontIndirectW)(const LOGFONTW *);
typedef HPALETTE  (WINAPI *pfn_CreatePalette)(const LOGPALETTE *);
typedef HGDIOBJ   (WINAPI *pfn_GetStockObject)(int);
typedef DWORD     (WINAPI *pfn_GetObjectType)(HGDIOBJ);
typedef int       (WINAPI *pfn_GetObjectW)(HANDLE, int, LPVOID);
typedef HGDIOBJ   (WINAPI *pfn_SelectObject)(HDC, HGDIOBJ);
typedef BOOL      (WINAPI *pfn_DeleteObject)(HGDIOBJ);

typedef struct _U32API {
    pfn_RegisterClassExW         RegisterClassExW;
    pfn_GetClassInfoExW          GetClassInfoExW;
    pfn_UnregisterClassW         UnregisterClassW;
    pfn_DefWindowProcW           DefWindowProcW;
    pfn_CreateWindowExW          CreateWindowExW;
    pfn_DestroyWindow            DestroyWindow;
    pfn_SetWindowPos             SetWindowPos;
    pfn_GetWindowRect            GetWindowRect;
    pfn_GetClientRect            GetClientRect;
    pfn_GetWindowLongPtrW        GetWindowLongPtrW;
    pfn_IsWindow                 IsWindow;
    pfn_IsWindowVisible          IsWindowVisible;
    pfn_IsWindowEnabled          IsWindowEnabled;
    pfn_IsChild                  IsChild;
    pfn_GetParent                GetParent;
    pfn_GetAncestor              GetAncestor;
    pfn_GetDesktopWindow         GetDesktopWindow;
    pfn_AdjustWindowRectEx       AdjustWindowRectEx;
    pfn_AdjustWindowRectExForDpi AdjustWindowRectExForDpi;
    pfn_PostMessageW             PostMessageW;
    pfn_PeekMessageW             PeekMessageW;
    pfn_SendMessageW             SendMessageW;
    pfn_SendMessageTimeoutW      SendMessageTimeoutW;
    pfn_SetPropW                 SetPropW;
    pfn_GetPropW                 GetPropW;
    pfn_RemovePropW              RemovePropW;
    pfn_CreateMenu               CreateMenu;
    pfn_CreatePopupMenu          CreatePopupMenu;
    pfn_InsertMenuItemW          InsertMenuItemW;
    pfn_GetMenuItemCount         GetMenuItemCount;
    pfn_GetMenuItemInfoW         GetMenuItemInfoW;
    pfn_SetMenuItemInfoW         SetMenuItemInfoW;
    pfn_CheckMenuItem            CheckMenuItem;
    pfn_EnableMenuItem           EnableMenuItem;
    pfn_DeleteMenu               DeleteMenu;
    pfn_RemoveMenu               RemoveMenu;
    pfn_DestroyMenu              DestroyMenu;
} U32API;

typedef struct _GDIAPI {
    pfn_CreateRectRgn            CreateRectRgn;
    pfn_CreateEllipticRgn        CreateEllipticRgn;
    pfn_CreateRoundRectRgn       CreateRoundRectRgn;
    pfn_CreatePolygonRgn         CreatePolygonRgn;
    pfn_CombineRgn               CombineRgn;
    pfn_GetRgnBox                GetRgnBox;
    pfn_PtInRegion               PtInRegion;
    pfn_RectInRegion             RectInRegion;
    pfn_EqualRgn                 EqualRgn;
    pfn_OffsetRgn                OffsetRgn;
    pfn_GetRegionData            GetRegionData;
    pfn_CreateCompatibleDC       CreateCompatibleDC;
    pfn_DeleteDC                 DeleteDC;
    pfn_SaveDC                   SaveDC;
    pfn_RestoreDC                RestoreDC;
    pfn_SetMapMode               SetMapMode;
    pfn_GetMapMode               GetMapMode;
    pfn_SetBkMode                SetBkMode;
    pfn_GetBkMode                GetBkMode;
    pfn_SetROP2                  SetROP2;
    pfn_GetROP2                  GetROP2;
    pfn_SetStretchBltMode        SetStretchBltMode;
    pfn_GetStretchBltMode        GetStretchBltMode;
    pfn_SelectClipRgn            SelectClipRgn;
    pfn_GetClipBox               GetClipBox;
    pfn_CreateDIBSection         CreateDIBSection;
    pfn_SetPixel                 SetPixel;
    pfn_GetPixel                 GetPixel;
    pfn_BitBlt                   BitBlt;
    pfn_StretchBlt               StretchBlt;
    pfn_GetDIBits                GetDIBits;
    pfn_AlphaBlend               AlphaBlend;
    pfn_CreatePen                CreatePen;
    pfn_ExtCreatePen             ExtCreatePen;
    pfn_CreateSolidBrush         CreateSolidBrush;
    pfn_CreateHatchBrush         CreateHatchBrush;
    pfn_CreateBitmap             CreateBitmap;
    pfn_CreateCompatibleBitmap   CreateCompatibleBitmap;
    pfn_CreateFontIndirectW      CreateFontIndirectW;
    pfn_CreatePalette            CreatePalette;
    pfn_GetStockObject           GetStockObject;
    pfn_GetObjectType            GetObjectType;
    pfn_GetObjectW               GetObjectW;
    pfn_SelectObject             SelectObject;
    pfn_DeleteObject             DeleteObject;
} GDIAPI;

static U32API g_u32;
static GDIAPI g_gdi;
static volatile int g_wm_close_seen = 0;

#define LOAD_U32(fn)        do { g_u32.fn = (pfn_##fn)gpa("user32.dll", #fn); } while (0)
#define LOAD_GDI(fn)        do { g_gdi.fn = (pfn_##fn)gpa("gdi32.dll", #fn); } while (0)

static void load_apis(void)
{
    LOAD_U32(RegisterClassExW);
    LOAD_U32(GetClassInfoExW);
    LOAD_U32(UnregisterClassW);
    LOAD_U32(DefWindowProcW);
    LOAD_U32(CreateWindowExW);
    LOAD_U32(DestroyWindow);
    LOAD_U32(SetWindowPos);
    LOAD_U32(GetWindowRect);
    LOAD_U32(GetClientRect);
    g_u32.GetWindowLongPtrW = (pfn_GetWindowLongPtrW)gpa("user32.dll",
                                  sizeof(void *) == 8 ? "GetWindowLongPtrW" : "GetWindowLongW");
    LOAD_U32(IsWindow);
    LOAD_U32(IsWindowVisible);
    LOAD_U32(IsWindowEnabled);
    LOAD_U32(IsChild);
    LOAD_U32(GetParent);
    LOAD_U32(GetAncestor);
    LOAD_U32(GetDesktopWindow);
    LOAD_U32(AdjustWindowRectEx);
    LOAD_U32(AdjustWindowRectExForDpi);
    LOAD_U32(PostMessageW);
    LOAD_U32(PeekMessageW);
    LOAD_U32(SendMessageW);
    LOAD_U32(SendMessageTimeoutW);
    LOAD_U32(SetPropW);
    LOAD_U32(GetPropW);
    LOAD_U32(RemovePropW);
    LOAD_U32(CreateMenu);
    LOAD_U32(CreatePopupMenu);
    LOAD_U32(InsertMenuItemW);
    LOAD_U32(GetMenuItemCount);
    LOAD_U32(GetMenuItemInfoW);
    LOAD_U32(SetMenuItemInfoW);
    LOAD_U32(CheckMenuItem);
    LOAD_U32(EnableMenuItem);
    LOAD_U32(DeleteMenu);
    LOAD_U32(RemoveMenu);
    LOAD_U32(DestroyMenu);

    LOAD_GDI(CreateRectRgn);
    LOAD_GDI(CreateEllipticRgn);
    LOAD_GDI(CreateRoundRectRgn);
    LOAD_GDI(CreatePolygonRgn);
    LOAD_GDI(CombineRgn);
    LOAD_GDI(GetRgnBox);
    LOAD_GDI(PtInRegion);
    LOAD_GDI(RectInRegion);
    LOAD_GDI(EqualRgn);
    LOAD_GDI(OffsetRgn);
    LOAD_GDI(GetRegionData);
    LOAD_GDI(CreateCompatibleDC);
    LOAD_GDI(DeleteDC);
    LOAD_GDI(SaveDC);
    LOAD_GDI(RestoreDC);
    LOAD_GDI(SetMapMode);
    LOAD_GDI(GetMapMode);
    LOAD_GDI(SetBkMode);
    LOAD_GDI(GetBkMode);
    LOAD_GDI(SetROP2);
    LOAD_GDI(GetROP2);
    LOAD_GDI(SetStretchBltMode);
    LOAD_GDI(GetStretchBltMode);
    LOAD_GDI(SelectClipRgn);
    LOAD_GDI(GetClipBox);
    LOAD_GDI(CreateDIBSection);
    LOAD_GDI(SetPixel);
    LOAD_GDI(GetPixel);
    LOAD_GDI(BitBlt);
    LOAD_GDI(StretchBlt);
    LOAD_GDI(GetDIBits);
    g_gdi.AlphaBlend = (pfn_AlphaBlend)gpa("msimg32.dll", "AlphaBlend");
    LOAD_GDI(CreatePen);
    LOAD_GDI(ExtCreatePen);
    LOAD_GDI(CreateSolidBrush);
    LOAD_GDI(CreateHatchBrush);
    LOAD_GDI(CreateBitmap);
    LOAD_GDI(CreateCompatibleBitmap);
    LOAD_GDI(CreateFontIndirectW);
    LOAD_GDI(CreatePalette);
    LOAD_GDI(GetStockObject);
    LOAD_GDI(GetObjectType);
    LOAD_GDI(GetObjectW);
    LOAD_GDI(SelectObject);
    LOAD_GDI(DeleteObject);
}

static LRESULT CALLBACK sweep9_wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_USER + 1) return (LRESULT)0x13572468;
    if (msg == WM_USER + 2) return (LRESULT)(wp + lp);
    if (msg == WM_CLOSE) {
        g_wm_close_seen++;
        return 0; /* Intercept without destroying window. */
    }
    return g_u32.DefWindowProcW ? g_u32.DefWindowProcW(hwnd, msg, wp, lp) : 0;
}

static const char *tag_hwnd(HWND h, HWND self, HWND par, HWND own, HWND desk)
{
    if (!h) return "null";
    if (h == self) return "self";
    if (par && h == par) return "par";
    if (own && h == own) return "own";
    if (desk && h == desk) return "desk";
    return "other";
}

/* Helper to create a top-down 32-bpp DIB section with direct BGRA pixel pointer. */
static HBITMAP make_dib32(int w, int h, uint32_t **out_bits)
{
    SW_BMI256 bmi;
    void *bits = NULL;
    memset(&bmi, 0, sizeof(bmi));
    bmi.bmiHeader.biSize        = sizeof(BITMAPINFOHEADER);
    bmi.bmiHeader.biWidth       = w;
    bmi.bmiHeader.biHeight      = -h;
    bmi.bmiHeader.biPlanes      = 1;
    bmi.bmiHeader.biBitCount    = 32;
    bmi.bmiHeader.biCompression = BI_RGB;
    HBITMAP hb = g_gdi.CreateDIBSection ? g_gdi.CreateDIBSection(NULL, (const BITMAPINFO *)&bmi, DIB_RGB_COLORS, &bits, NULL, 0) : NULL;
    if (out_bits) *out_bits = (uint32_t *)bits;
    if (hb && bits) memset(bits, 0, (size_t)w * (size_t)h * 4u);
    return hb;
}

static void fill_u32(uint32_t *p, size_t n, uint32_t v)
{
    for (size_t i = 0; i < n; i++) p[i] = v;
}

/* =========================================================================
 * Section 1: User32 Windowing (CreateWindowExW, SetWindowPos, AdjustRect)
 * ========================================================================= */
static void probe_sec1_windowing(HINSTANCE hinst, const WCHAR *cls_name)
{
    if (!g_u32.CreateWindowExW || !g_u32.DestroyWindow) return;

    HWND h_desk  = g_u32.GetDesktopWindow ? g_u32.GetDesktopWindow() : NULL;
    HWND h_bad   = (HWND)SW_BAD_HANDLE;
    HWND h_par   = g_u32.CreateWindowExW(0, cls_name, L"Par", WS_POPUP,
                                         100, 100, 200, 150, NULL, NULL, hinst, NULL);
    HWND h_own   = g_u32.CreateWindowExW(0, cls_name, L"Own", WS_POPUP,
                                         100, 100, 200, 150, NULL, NULL, hinst, NULL);

    /* 1a. CreateWindowExW style x exstyle x parent matrix */
    enum { PAR_NONE = 0, PAR_PARENT = 1, PAR_OWNER = 2, PAR_MSG = 3 };
    typedef struct {
        const char *name;
        const WCHAR *cls;
        DWORD style;
        DWORD exstyle;
        int par_kind;
        int check_rect;
    } WinCase;

    const WinCase cases[] = {
        { "overlapped",        cls_name,                  WS_OVERLAPPEDWINDOW, 0,                                                     PAR_NONE,   1 },
        { "popup",             cls_name,                  WS_POPUP,            0,                                                     PAR_NONE,   1 },
        { "popup_border",      cls_name,                  WS_POPUP|WS_BORDER,  0,                                                     PAR_NONE,   1 },
        { "popup_caption",     cls_name,                  WS_POPUP|WS_CAPTION, 0,                                                     PAR_NONE,   0 },
        { "popup_thickframe",  cls_name,                  WS_POPUP|WS_THICKFRAME, 0,                                                  PAR_NONE,   0 },
        { "popup_disabled",    cls_name,                  WS_POPUP|WS_DISABLED,0,                                                     PAR_NONE,   1 },
        { "popup_owned",       cls_name,                  WS_POPUP,            0,                                                     PAR_OWNER,  1 },
        { "child_with_par",    cls_name,                  WS_CHILD,            0,                                                     PAR_PARENT, 1 },
        { "child_no_par",      cls_name,                  WS_CHILD,            0,                                                     PAR_NONE,   0 },
        { "child_popup",       cls_name,                  WS_CHILD|WS_POPUP,   0,                                                     PAR_PARENT, 1 },
        { "border_only",       cls_name,                  WS_BORDER,           0,                                                     PAR_NONE,   0 },
        { "caption_only",      cls_name,                  WS_CAPTION,          0,                                                     PAR_NONE,   0 },
        { "thickframe_only",   cls_name,                  WS_THICKFRAME,       0,                                                     PAR_NONE,   0 },
        { "ex_toolwindow",     cls_name,                  WS_OVERLAPPEDWINDOW, WS_EX_TOOLWINDOW,                                      PAR_NONE,   0 },
        { "ex_topmost",        cls_name,                  WS_POPUP,            WS_EX_TOPMOST,                                         PAR_NONE,   1 },
        { "ex_noactivate",     cls_name,                  WS_POPUP,            WS_EX_NOACTIVATE,                                      PAR_NONE,   1 },
        { "ex_clientedge",     cls_name,                  WS_POPUP,            WS_EX_CLIENTEDGE,                                      PAR_NONE,   1 },
        { "ex_appwindow",      cls_name,                  WS_POPUP,            WS_EX_APPWINDOW,                                       PAR_NONE,   1 },
        { "ex_combo",          cls_name,                  WS_POPUP|WS_CAPTION, WS_EX_TOOLWINDOW|WS_EX_CLIENTEDGE|WS_EX_TOPMOST,       PAR_NONE,   0 },
        { "hwnd_message",      cls_name,                  0,                   0,                                                     PAR_MSG,    0 },
        { "hwnd_message_child",cls_name,                  WS_CHILD,            0,                                                     PAR_MSG,    0 },
        { "bogus_class",       L"TitaniaNoSuchClass999",  WS_POPUP,            0,                                                     PAR_NONE,   0 },
        { "null_class",        NULL,                      WS_POPUP,            0,                                                     PAR_NONE,   0 }
    };

    char key[96], ret_s[64], aux_s[160], mut_s[128], gles[32];
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        HWND hp = NULL;
        if (cases[i].par_kind == PAR_PARENT) hp = h_par;
        else if (cases[i].par_kind == PAR_OWNER) hp = h_own;
        else if (cases[i].par_kind == PAR_MSG) hp = SW_HWND_MESSAGE;

        HWND hw = NULL;
        DWORD gle = GLE_SENTINEL;
        snprintf(key, sizeof(key), "win.create.%s", cases[i].name);
        SetLastError(GLE_SENTINEL);
        SW_TRY_BEGIN();
            hw = g_u32.CreateWindowExW(cases[i].exstyle, cases[i].cls, L"W", cases[i].style,
                                       100, 100, 200, 150, hp, NULL, hinst, NULL);
            gle = GetLastError();
        SW_TRY_END();
        fmt_gle(gles, sizeof(gles), gle);
        if (hw) {
            DWORD st = g_u32.GetWindowLongPtrW ? (DWORD)g_u32.GetWindowLongPtrW(hw, GWL_STYLE) : 0;
            DWORD ex = g_u32.GetWindowLongPtrW ? (DWORD)g_u32.GetWindowLongPtrW(hw, GWL_EXSTYLE) : 0;
            int isw  = g_u32.IsWindow ? (g_u32.IsWindow(hw) != 0) : -1;
            int isv  = g_u32.IsWindowVisible ? (g_u32.IsWindowVisible(hw) != 0) : -1;
            int ise  = g_u32.IsWindowEnabled ? (g_u32.IsWindowEnabled(hw) != 0) : -1;
            int isc  = (g_u32.IsChild && h_par) ? (g_u32.IsChild(h_par, hw) != 0) : 0;
            HWND gp  = g_u32.GetParent ? g_u32.GetParent(hw) : NULL;
            HWND ga1 = g_u32.GetAncestor ? g_u32.GetAncestor(hw, GA_PARENT) : NULL;
            HWND ga2 = g_u32.GetAncestor ? g_u32.GetAncestor(hw, GA_ROOT) : NULL;
            HWND ga3 = g_u32.GetAncestor ? g_u32.GetAncestor(hw, GA_ROOTOWNER) : NULL;
            snprintf(ret_s, sizeof(ret_s), "ok=1");
            snprintf(aux_s, sizeof(aux_s), "st=0x%08lx;ex=0x%08lx", (unsigned long)st, (unsigned long)ex);
            snprintf(mut_s, sizeof(mut_s), "w=%d;v=%d;e=%d;c=%d;p=%s;a=%s/%s/%s",
                     isw, isv, ise, isc,
                     tag_hwnd(gp, hw, h_par, h_own, h_desk),
                     tag_hwnd(ga1, hw, h_par, h_own, h_desk),
                     tag_hwnd(ga2, hw, h_par, h_own, h_desk),
                     tag_hwnd(ga3, hw, h_par, h_own, h_desk));
            emit4(key, _exc, _exc_code, ret_s, aux_s, mut_s);

            if (cases[i].check_rect && g_u32.GetWindowRect && g_u32.GetClientRect) {
                RECT wr, cr;
                memset(&wr, 0xA5, sizeof(wr));
                memset(&cr, 0xA5, sizeof(cr));
                BOOL ow = g_u32.GetWindowRect(hw, &wr);
                BOOL oc = g_u32.GetClientRect(hw, &cr);
                snprintf(key, sizeof(key), "win.rect.%s", cases[i].name);
                snprintf(ret_s, sizeof(ret_s), "ok=%d/%d", ow != 0, oc != 0);
                snprintf(aux_s, sizeof(aux_s), "wr=%ld,%ld,%ld,%ld",
                         (long)wr.left, (long)wr.top, (long)wr.right, (long)wr.bottom);
                snprintf(mut_s, sizeof(mut_s), "cr=%ld,%ld,%ld,%ld",
                         (long)cr.left, (long)cr.top, (long)cr.right, (long)cr.bottom);
                emit4(key, 0, 0, ret_s, aux_s, mut_s);
            }
            g_u32.DestroyWindow(hw);
        } else {
            snprintf(ret_s, sizeof(ret_s), "ok=0");
            snprintf(aux_s, sizeof(aux_s), "gle=%s", gles);
            emit4(key, _exc, _exc_code, ret_s, aux_s, "mut=0");
        }
        SW_TRY_DONE();
    }

    /* 1b. DestroyWindow & IsWindow* / Rects on invalid & destroyed handles */
    {
        HWND hd = g_u32.CreateWindowExW(0, cls_name, L"D", WS_POPUP, 100, 100, 40, 40, NULL, NULL, hinst, NULL);
        struct { const char *name; HWND h; } dcases[4];
        dcases[0].name = "valid"; dcases[0].h = hd;
        dcases[1].name = "twice"; dcases[1].h = hd;
        dcases[2].name = "null";  dcases[2].h = NULL;
        dcases[3].name = "bad";   dcases[3].h = h_bad;
        for (int i = 0; i < 4; i++) {
            BOOL ok = FALSE;
            DWORD gle = GLE_SENTINEL;
            snprintf(key, sizeof(key), "win.destroy.%s", dcases[i].name);
            SetLastError(GLE_SENTINEL);
            SW_TRY_BEGIN();
                ok = g_u32.DestroyWindow(dcases[i].h);
                gle = GetLastError();
            SW_TRY_END();
            fmt_gle(gles, sizeof(gles), gle);
            int isw = g_u32.IsWindow ? (g_u32.IsWindow(dcases[i].h) != 0) : -1;
            snprintf(ret_s, sizeof(ret_s), "ok=%d", ok != 0);
            snprintf(aux_s, sizeof(aux_s), "gle=%s", gles);
            snprintf(mut_s, sizeof(mut_s), "isw=%d", isw);
            emit4(key, _exc, _exc_code, ret_s, aux_s, mut_s);
            SW_TRY_DONE();
        }
        for (int b = 0; b < 2; b++) {
            HWND h = (b == 0) ? NULL : h_bad;
            const char *hn = (b == 0) ? "null" : "bad";
            RECT rc;
            memset(&rc, FILL_BYTE, sizeof(rc));
            DWORD gle = GLE_SENTINEL;
            BOOL ok = FALSE;
            snprintf(key, sizeof(key), "win.getrect.%s", hn);
            SetLastError(GLE_SENTINEL);
            SW_TRY_BEGIN();
                ok = g_u32.GetWindowRect ? g_u32.GetWindowRect(h, &rc) : FALSE;
                gle = GetLastError();
            SW_TRY_END();
            fmt_gle(gles, sizeof(gles), gle);
            snprintf(ret_s, sizeof(ret_s), "ok=%d", ok != 0);
            snprintf(aux_s, sizeof(aux_s), "gle=%s", gles);
            snprintf(mut_s, sizeof(mut_s), "mut=%d", buf_mutated((const unsigned char *)&rc, sizeof(rc), FILL_BYTE));
            emit4(key, _exc, _exc_code, ret_s, aux_s, mut_s);
            SW_TRY_DONE();

            memset(&rc, FILL_BYTE, sizeof(rc));
            gle = GLE_SENTINEL;
            ok = FALSE;
            snprintf(key, sizeof(key), "win.getclient.%s", hn);
            SetLastError(GLE_SENTINEL);
            SW_TRY_BEGIN();
                ok = g_u32.GetClientRect ? g_u32.GetClientRect(h, &rc) : FALSE;
                gle = GetLastError();
            SW_TRY_END();
            fmt_gle(gles, sizeof(gles), gle);
            snprintf(ret_s, sizeof(ret_s), "ok=%d", ok != 0);
            snprintf(aux_s, sizeof(aux_s), "gle=%s", gles);
            snprintf(mut_s, sizeof(mut_s), "mut=%d", buf_mutated((const unsigned char *)&rc, sizeof(rc), FILL_BYTE));
            emit4(key, _exc, _exc_code, ret_s, aux_s, mut_s);
            SW_TRY_DONE();
        }
    }

    /* 1c. SetWindowPos matrix on dedicated hidden borderless WS_POPUP & WS_CHILD windows */
    if (g_u32.SetWindowPos && g_u32.GetWindowRect && g_u32.GetWindowLongPtrW) {
        HWND hs    = g_u32.CreateWindowExW(0, cls_name, L"Swp", WS_POPUP,
                                           100, 100, 200, 150, NULL, NULL, hinst, NULL);
        HWND hs_ch = h_par ? g_u32.CreateWindowExW(0, cls_name, L"SwpCh", WS_CHILD,
                                                   10, 10, 80, 60, h_par, NULL, hinst, NULL) : NULL;
        typedef struct {
            const char *name;
            int target_kind; /* 0=NULL, 1=hs, 2=bad, 3=hs_ch (child of hidden h_par) */
            HWND after;
            int x, y, cx, cy;
            UINT flags;
        } SwpCase;
        const SwpCase scases[] = {
            { "move_size",        1, NULL,              120, 130, 240, 180, SWP_NOZORDER | SWP_NOACTIVATE },
            { "nosize",           1, NULL,              150, 160,  50,  50, SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE },
            { "nomove",           1, NULL,               10,  20, 260, 190, SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE },
            { "nomove_nosize",    1, NULL,                0,   0,   0,   0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE },
            { "framechanged",     1, NULL,                0,   0,   0,   0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED },
            { "showwindow",       3, NULL,                0,   0,   0,   0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_SHOWWINDOW },
            { "hidewindow",       3, NULL,                0,   0,   0,   0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_HIDEWINDOW },
            { "topmost",          1, SW_HWND_TOPMOST,     0,   0,   0,   0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE },
            { "notopmost",        1, SW_HWND_NOTOPMOST,   0,   0,   0,   0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE },
            { "topmost_nozorder", 1, SW_HWND_TOPMOST,     0,   0,   0,   0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE },
            { "hwnd_top",         1, SW_HWND_TOP,         0,   0,   0,   0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE },
            { "hwnd_bottom",      1, SW_HWND_BOTTOM,      0,   0,   0,   0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE },
            { "bad_hwnd",         2, NULL,                0,   0,   0,   0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER },
            { "null_hwnd",        0, NULL,                0,   0,   0,   0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER }
        };
        for (size_t i = 0; i < sizeof(scases) / sizeof(scases[0]); i++) {
            int is_real = (scases[i].target_kind == 1 || scases[i].target_kind == 3);
            HWND target = (scases[i].target_kind == 1) ? hs :
                          ((scases[i].target_kind == 3) ? hs_ch :
                          ((scases[i].target_kind == 2) ? h_bad : NULL));
            if (is_real && !target) continue;
            RECT before = { 0, 0, 0, 0 }, after = { 0, 0, 0, 0 };
            if (is_real) g_u32.GetWindowRect(target, &before);
            BOOL ok = FALSE;
            DWORD gle = GLE_SENTINEL;
            snprintf(key, sizeof(key), "win.swp.%s", scases[i].name);
            SetLastError(GLE_SENTINEL);
            SW_TRY_BEGIN();
                ok = g_u32.SetWindowPos(target, scases[i].after,
                                        scases[i].x, scases[i].y, scases[i].cx, scases[i].cy,
                                        scases[i].flags);
                gle = GetLastError();
            SW_TRY_END();
            fmt_gle(gles, sizeof(gles), gle);
            snprintf(ret_s, sizeof(ret_s), "ok=%d", ok != 0);
            if (is_real) {
                g_u32.GetWindowRect(target, &after);
                DWORD st = (DWORD)g_u32.GetWindowLongPtrW(target, GWL_STYLE);
                DWORD ex = (DWORD)g_u32.GetWindowLongPtrW(target, GWL_EXSTYLE);
                snprintf(aux_s, sizeof(aux_s), "dx=%ld,dy=%ld,w=%ld,h=%ld",
                         (long)(after.left - before.left), (long)(after.top - before.top),
                         (long)(after.right - after.left), (long)(after.bottom - after.top));
                snprintf(mut_s, sizeof(mut_s), "top=%d;vis=%d",
                         (ex & WS_EX_TOPMOST) ? 1 : 0, (st & WS_VISIBLE) ? 1 : 0);
            } else {
                snprintf(aux_s, sizeof(aux_s), "gle=%s", gles);
                snprintf(mut_s, sizeof(mut_s), "mut=0");
            }
            emit4(key, _exc, _exc_code, ret_s, aux_s, mut_s);
            SW_TRY_DONE();
        }
        if (hs_ch) g_u32.DestroyWindow(hs_ch);
        if (hs) g_u32.DestroyWindow(hs);
    }

    /* 1d. AdjustWindowRectEx & AdjustWindowRectExForDpi */
    typedef struct {
        const char *name;
        DWORD style;
        DWORD exstyle;
    } AdjCase;
    const AdjCase acases[] = {
        { "popup",         WS_POPUP,                 0 },
        { "border",        WS_POPUP | WS_BORDER,     0 },
        { "caption",       WS_POPUP | WS_CAPTION,    0 },
        { "overlapped",    WS_OVERLAPPEDWINDOW,      0 },
        { "clientedge",    WS_POPUP,                 WS_EX_CLIENTEDGE },
        { "toolwin",       WS_OVERLAPPEDWINDOW,      WS_EX_TOOLWINDOW },
        { "overlapped_ce", WS_OVERLAPPEDWINDOW,      WS_EX_CLIENTEDGE },
        { "child_border",  WS_CHILD | WS_BORDER,     0 }
    };
    if (g_u32.AdjustWindowRectEx) {
        for (size_t i = 0; i < sizeof(acases) / sizeof(acases[0]); i++) {
            for (int m = 0; m <= 1; m++) {
                RECT rc = { 100, 100, 300, 250 };
                BOOL ok = FALSE;
                DWORD gle = GLE_SENTINEL;
                snprintf(key, sizeof(key), "win.adj.%s.m%d", acases[i].name, m);
                SetLastError(GLE_SENTINEL);
                SW_TRY_BEGIN();
                    ok = g_u32.AdjustWindowRectEx(&rc, acases[i].style, m, acases[i].exstyle);
                    gle = GetLastError();
                SW_TRY_END();
                fmt_gle(gles, sizeof(gles), gle);
                snprintf(ret_s, sizeof(ret_s), "ok=%d", ok != 0);
                snprintf(aux_s, sizeof(aux_s), "gle=%s", gles);
                snprintf(mut_s, sizeof(mut_s), "rc=%ld,%ld,%ld,%ld",
                         (long)rc.left, (long)rc.top, (long)rc.right, (long)rc.bottom);
                emit4(key, _exc, _exc_code, ret_s, aux_s, mut_s);
                SW_TRY_DONE();
            }
        }
        {
            BOOL ok = FALSE;
            DWORD gle = GLE_SENTINEL;
            SetLastError(GLE_SENTINEL);
            SW_TRY_BEGIN();
                ok = g_u32.AdjustWindowRectEx(NULL, WS_OVERLAPPEDWINDOW, FALSE, 0);
                gle = GetLastError();
            SW_TRY_END();
            fmt_gle(gles, sizeof(gles), gle);
            snprintf(ret_s, sizeof(ret_s), "ok=%d", ok != 0);
            snprintf(aux_s, sizeof(aux_s), "gle=%s", gles);
            emit4("win.adj.null_rect", _exc, _exc_code, ret_s, aux_s, "mut=0");
            SW_TRY_DONE();
        }
    }
    if (g_u32.AdjustWindowRectExForDpi) {
        static const UINT dpis[3] = { 96u, 144u, 192u };
        for (size_t i = 0; i < 6; i++) {
            for (int m = 0; m <= 1; m++) {
                for (size_t d = 0; d < 3; d++) {
                    RECT rc = { 100, 100, 300, 250 };
                    BOOL ok = FALSE;
                    DWORD gle = GLE_SENTINEL;
                    snprintf(key, sizeof(key), "win.adj_dpi.%s.m%d.d%u", acases[i].name, m, dpis[d]);
                    SetLastError(GLE_SENTINEL);
                    SW_TRY_BEGIN();
                        ok = g_u32.AdjustWindowRectExForDpi(&rc, acases[i].style, m, acases[i].exstyle, dpis[d]);
                        gle = GetLastError();
                    SW_TRY_END();
                    fmt_gle(gles, sizeof(gles), gle);
                    snprintf(ret_s, sizeof(ret_s), "ok=%d", ok != 0);
                    snprintf(aux_s, sizeof(aux_s), "gle=%s", gles);
                    snprintf(mut_s, sizeof(mut_s), "rc=%ld,%ld,%ld,%ld",
                             (long)rc.left, (long)rc.top, (long)rc.right, (long)rc.bottom);
                    emit4(key, _exc, _exc_code, ret_s, aux_s, mut_s);
                    SW_TRY_DONE();
                }
            }
        }
        static const struct { const char *name; UINT dpi; int null_rc; } bad_dpis[] = {
            { "dpi0",    0u,          0 },
            { "dpi_neg", (UINT)-1,    0 },
            { "null_rc", 96u,         1 }
        };
        for (size_t i = 0; i < sizeof(bad_dpis) / sizeof(bad_dpis[0]); i++) {
            RECT rc = { 100, 100, 300, 250 };
            BOOL ok = FALSE;
            DWORD gle = GLE_SENTINEL;
            snprintf(key, sizeof(key), "win.adj_dpi.err.%s", bad_dpis[i].name);
            SetLastError(GLE_SENTINEL);
            SW_TRY_BEGIN();
                ok = g_u32.AdjustWindowRectExForDpi(bad_dpis[i].null_rc ? NULL : &rc,
                                                    WS_OVERLAPPEDWINDOW, FALSE, 0, bad_dpis[i].dpi);
                gle = GetLastError();
            SW_TRY_END();
            fmt_gle(gles, sizeof(gles), gle);
            snprintf(ret_s, sizeof(ret_s), "ok=%d", ok != 0);
            snprintf(aux_s, sizeof(aux_s), "gle=%s", gles);
            snprintf(mut_s, sizeof(mut_s), "rc=%ld,%ld,%ld,%ld",
                     (long)rc.left, (long)rc.top, (long)rc.right, (long)rc.bottom);
            emit4(key, _exc, _exc_code, ret_s, aux_s, mut_s);
            SW_TRY_DONE();
        }
    }

    if (h_own) g_u32.DestroyWindow(h_own);
    if (h_par) g_u32.DestroyWindow(h_par);
}

/* =========================================================================
 * Section 2: Messaging, Properties & Class Lifecycle
 * ========================================================================= */
static void probe_sec2_msg_prop_cls(HINSTANCE hinst, const WCHAR *cls_name)
{
    char ret_s[64], aux_s[128], mut_s[128], gles[32];
    HWND h_bad = (HWND)SW_BAD_HANDLE;

    /* 2a. RegisterClassExW / GetClassInfoExW / UnregisterClassW lifecycle */
    if (g_u32.RegisterClassExW && g_u32.GetClassInfoExW && g_u32.UnregisterClassW) {
        const WCHAR *tmp_cls = L"TitaniaSweep9TmpCls";
        WNDCLASSEXW wc;
        DWORD gle;
        ATOM a;
        BOOL ok;

        /* Invalid cbSize = 0 and 4 */
        static const UINT bad_sz[2] = { 0u, 4u };
        for (int i = 0; i < 2; i++) {
            memset(&wc, 0, sizeof(wc));
            wc.cbSize = bad_sz[i];
            wc.lpfnWndProc = sweep9_wndproc;
            wc.hInstance = hinst;
            wc.lpszClassName = tmp_cls;
            a = 0; gle = GLE_SENTINEL;
            SetLastError(GLE_SENTINEL);
            SW_TRY_BEGIN();
                a = g_u32.RegisterClassExW(&wc);
                gle = GetLastError();
            SW_TRY_END();
            fmt_gle(gles, sizeof(gles), gle);
            snprintf(ret_s, sizeof(ret_s), "ok=%d", a != 0);
            snprintf(aux_s, sizeof(aux_s), "gle=%s", gles);
            emit4(i == 0 ? "cls.reg.cbsize0" : "cls.reg.cbsize4", _exc, _exc_code, ret_s, aux_s, "mut=0");
            SW_TRY_DONE();
        }

        /* Valid registration */
        memset(&wc, 0, sizeof(wc));
        wc.cbSize = sizeof(wc);
        wc.style = CS_HREDRAW | CS_VREDRAW;
        wc.lpfnWndProc = sweep9_wndproc;
        wc.cbWndExtra = 16;
        wc.hInstance = hinst;
        wc.lpszClassName = tmp_cls;
        a = 0; gle = GLE_SENTINEL;
        SetLastError(GLE_SENTINEL);
        SW_TRY_BEGIN();
            a = g_u32.RegisterClassExW(&wc);
            gle = GetLastError();
        SW_TRY_END();
        fmt_gle(gles, sizeof(gles), gle);
        snprintf(ret_s, sizeof(ret_s), "ok=%d", a != 0);
        snprintf(aux_s, sizeof(aux_s), "gle=%s", gles);
        emit4("cls.reg.valid", _exc, _exc_code, ret_s, aux_s, "mut=0");
        SW_TRY_DONE();

        /* Duplicate registration -> ERROR_CLASS_ALREADY_EXISTS (1410) */
        a = 0; gle = GLE_SENTINEL;
        SetLastError(GLE_SENTINEL);
        SW_TRY_BEGIN();
            a = g_u32.RegisterClassExW(&wc);
            gle = GetLastError();
        SW_TRY_END();
        fmt_gle(gles, sizeof(gles), gle);
        snprintf(ret_s, sizeof(ret_s), "ok=%d", a != 0);
        snprintf(aux_s, sizeof(aux_s), "gle=%s", gles);
        emit4("cls.reg.dup", _exc, _exc_code, ret_s, aux_s, "mut=0");
        SW_TRY_DONE();

        /* GetClassInfoExW valid & missing */
        WNDCLASSEXW qi;
        memset(&qi, 0, sizeof(qi));
        qi.cbSize = sizeof(qi);
        ok = FALSE; gle = GLE_SENTINEL;
        SetLastError(GLE_SENTINEL);
        SW_TRY_BEGIN();
            ok = g_u32.GetClassInfoExW(hinst, tmp_cls, &qi);
            gle = GetLastError();
        SW_TRY_END();
        fmt_gle(gles, sizeof(gles), gle);
        snprintf(ret_s, sizeof(ret_s), "ok=%d", ok != 0);
        snprintf(aux_s, sizeof(aux_s), "gle=%s", gles);
        snprintf(mut_s, sizeof(mut_s), "st=0x%x;extra=%d", (unsigned)qi.style, qi.cbWndExtra);
        emit4("cls.getinfo.valid", _exc, _exc_code, ret_s, aux_s, mut_s);
        SW_TRY_DONE();

        memset(&qi, 0, sizeof(qi));
        qi.cbSize = sizeof(qi);
        ok = FALSE; gle = GLE_SENTINEL;
        SetLastError(GLE_SENTINEL);
        SW_TRY_BEGIN();
            ok = g_u32.GetClassInfoExW(hinst, L"TitaniaNoSuchCls9", &qi);
            gle = GetLastError();
        SW_TRY_END();
        fmt_gle(gles, sizeof(gles), gle);
        snprintf(ret_s, sizeof(ret_s), "ok=%d", ok != 0);
        snprintf(aux_s, sizeof(aux_s), "gle=%s", gles);
        emit4("cls.getinfo.missing", _exc, _exc_code, ret_s, aux_s, "mut=0");
        SW_TRY_DONE();

        /* UnregisterClassW while window exists -> ERROR_CLASS_HAS_WINDOWS (1412) */
        HWND ht = g_u32.CreateWindowExW ? g_u32.CreateWindowExW(0, tmp_cls, L"T", WS_POPUP,
                                                                100, 100, 32, 32, NULL, NULL, hinst, NULL) : NULL;
        ok = FALSE; gle = GLE_SENTINEL;
        SetLastError(GLE_SENTINEL);
        SW_TRY_BEGIN();
            ok = g_u32.UnregisterClassW(tmp_cls, hinst);
            gle = GetLastError();
        SW_TRY_END();
        fmt_gle(gles, sizeof(gles), gle);
        snprintf(ret_s, sizeof(ret_s), "ok=%d", ok != 0);
        snprintf(aux_s, sizeof(aux_s), "gle=%s", gles);
        emit4("cls.unreg.has_win", _exc, _exc_code, ret_s, aux_s, "mut=0");
        SW_TRY_DONE();

        if (ht && g_u32.DestroyWindow) g_u32.DestroyWindow(ht);

        /* UnregisterClassW after destroy -> ok=1 */
        ok = FALSE; gle = GLE_SENTINEL;
        SetLastError(GLE_SENTINEL);
        SW_TRY_BEGIN();
            ok = g_u32.UnregisterClassW(tmp_cls, hinst);
            gle = GetLastError();
        SW_TRY_END();
        fmt_gle(gles, sizeof(gles), gle);
        snprintf(ret_s, sizeof(ret_s), "ok=%d", ok != 0);
        snprintf(aux_s, sizeof(aux_s), "gle=%s", gles);
        emit4("cls.unreg.after_destroy", _exc, _exc_code, ret_s, aux_s, "mut=0");
        SW_TRY_DONE();

        /* UnregisterClassW twice -> ERROR_CLASS_DOES_NOT_EXIST (1411) */
        ok = FALSE; gle = GLE_SENTINEL;
        SetLastError(GLE_SENTINEL);
        SW_TRY_BEGIN();
            ok = g_u32.UnregisterClassW(tmp_cls, hinst);
            gle = GetLastError();
        SW_TRY_END();
        fmt_gle(gles, sizeof(gles), gle);
        snprintf(ret_s, sizeof(ret_s), "ok=%d", ok != 0);
        snprintf(aux_s, sizeof(aux_s), "gle=%s", gles);
        emit4("cls.unreg.twice", _exc, _exc_code, ret_s, aux_s, "mut=0");
        SW_TRY_DONE();
    }

    if (!g_u32.CreateWindowExW || !g_u32.DestroyWindow) return;
    HWND hm = g_u32.CreateWindowExW(0, cls_name, L"InitTitle", WS_POPUP,
                                    100, 100, 64, 64, NULL, NULL, hinst, NULL);
    if (!hm) return;

    /* Drain any queued messages before starting post/peek tests. */
    if (g_u32.PeekMessageW) {
        MSG dm;
        for (int i = 0; i < 64 && g_u32.PeekMessageW(&dm, hm, 0, 0, PM_REMOVE); i++) {}
    }

    /* 2b. PostMessageW & PeekMessageW */
    if (g_u32.PostMessageW && g_u32.PeekMessageW) {
        static const struct { const char *name; int bad; UINT msg; WPARAM wp; LPARAM lp; } pcases[] = {
            { "u10",      0, WM_USER + 10, 0x11u, 0x22 },
            { "u11",      0, WM_USER + 11, 0x33u, 0x44 },
            { "u20",      0, WM_USER + 20, 0x55u, 0x66 },
            { "bad_hwnd", 1, WM_USER + 1,  0u,    0    }
        };
        char key[96];
        for (size_t i = 0; i < sizeof(pcases) / sizeof(pcases[0]); i++) {
            BOOL ok = FALSE;
            DWORD gle = GLE_SENTINEL;
            snprintf(key, sizeof(key), "msg.post.%s", pcases[i].name);
            SetLastError(GLE_SENTINEL);
            SW_TRY_BEGIN();
                ok = g_u32.PostMessageW(pcases[i].bad ? h_bad : hm, pcases[i].msg, pcases[i].wp, pcases[i].lp);
                gle = GetLastError();
            SW_TRY_END();
            fmt_gle(gles, sizeof(gles), gle);
            snprintf(ret_s, sizeof(ret_s), "ok=%d", ok != 0);
            snprintf(aux_s, sizeof(aux_s), "gle=%s", gles);
            emit4(key, _exc, _exc_code, ret_s, aux_s, "mut=0");
            SW_TRY_DONE();
        }

        static const struct { const char *name; int bad; UINT lo, hi, fl; } kcases[] = {
            { "filter_miss",   0, WM_USER + 50, WM_USER + 60, PM_NOREMOVE },
            { "u20_noremove",  0, WM_USER + 20, WM_USER + 20, PM_NOREMOVE },
            { "u20_remove",    0, WM_USER + 20, WM_USER + 20, PM_REMOVE   },
            { "u20_gone",      0, WM_USER + 20, WM_USER + 20, PM_REMOVE   },
            { "u10_noremove",  0, WM_USER + 10, WM_USER + 15, PM_NOREMOVE },
            { "u10_remove",    0, WM_USER + 10, WM_USER + 15, PM_REMOVE   },
            { "u11_remove",    0, WM_USER + 10, WM_USER + 15, PM_REMOVE   },
            { "u10_empty",     0, WM_USER + 10, WM_USER + 15, PM_REMOVE   },
            { "bad_hwnd",      1, 0,            0,            PM_NOREMOVE }
        };
        for (size_t i = 0; i < sizeof(kcases) / sizeof(kcases[0]); i++) {
            MSG m;
            memset(&m, 0, sizeof(m));
            BOOL ok = FALSE;
            DWORD gle = GLE_SENTINEL;
            snprintf(key, sizeof(key), "msg.peek.%s", kcases[i].name);
            SetLastError(GLE_SENTINEL);
            SW_TRY_BEGIN();
                ok = g_u32.PeekMessageW(&m, kcases[i].bad ? h_bad : hm, kcases[i].lo, kcases[i].hi, kcases[i].fl);
                gle = GetLastError();
            SW_TRY_END();
            fmt_gle(gles, sizeof(gles), gle);
            snprintf(ret_s, sizeof(ret_s), "ok=%d", ok != 0);
            snprintf(aux_s, sizeof(aux_s), "gle=%s", gles);
            if (ok) {
                snprintf(mut_s, sizeof(mut_s), "m=0x%x;w=0x%lx;l=0x%lx",
                         (unsigned)m.message, (unsigned long)m.wParam, (unsigned long)m.lParam);
            } else {
                snprintf(mut_s, sizeof(mut_s), "m=0");
            }
            emit4(key, _exc, _exc_code, ret_s, aux_s, mut_s);
            SW_TRY_DONE();
        }
    }

    /* 2c. SendMessageW & SendMessageTimeoutW */
    if (g_u32.SendMessageW) {
        LRESULT r;
        DWORD gle;

        /* WM_NULL, WM_USER+1, WM_USER+2, WM_SETTEXT, WM_GETTEXTLENGTH, WM_CLOSE, bad_hwnd */
        static const struct { const char *name; int bad; UINT msg; WPARAM wp; LPARAM lp; } scases[] = {
            { "wm_null",  0, WM_NULL,          0u,    0   },
            { "wm_user1", 0, WM_USER + 1,      0x11u, 0x22},
            { "wm_user2", 0, WM_USER + 2,      100u,  234 },
            { "bad_hwnd", 1, WM_NULL,          0u,    0   }
        };
        char key[96];
        for (size_t i = 0; i < sizeof(scases) / sizeof(scases[0]); i++) {
            r = 0; gle = GLE_SENTINEL;
            snprintf(key, sizeof(key), "msg.send.%s", scases[i].name);
            SetLastError(GLE_SENTINEL);
            SW_TRY_BEGIN();
                r = g_u32.SendMessageW(scases[i].bad ? h_bad : hm, scases[i].msg, scases[i].wp, scases[i].lp);
                gle = GetLastError();
            SW_TRY_END();
            fmt_gle(gles, sizeof(gles), gle);
            snprintf(ret_s, sizeof(ret_s), "ret=0x%lx", (unsigned long)(uintptr_t)r);
            snprintf(aux_s, sizeof(aux_s), "gle=%s", gles);
            emit4(key, _exc, _exc_code, ret_s, aux_s, "mut=0");
            SW_TRY_DONE();
        }

        /* WM_SETTEXT / WM_GETTEXTLENGTH / WM_GETTEXT */
        r = 0; gle = GLE_SENTINEL;
        SetLastError(GLE_SENTINEL);
        SW_TRY_BEGIN();
            r = g_u32.SendMessageW(hm, WM_SETTEXT, 0, (LPARAM)L"Sweep9Title");
            gle = GetLastError();
        SW_TRY_END();
        fmt_gle(gles, sizeof(gles), gle);
        snprintf(ret_s, sizeof(ret_s), "ret=%ld", (long)r);
        snprintf(aux_s, sizeof(aux_s), "gle=%s", gles);
        emit4("msg.send.settext", _exc, _exc_code, ret_s, aux_s, "mut=0");
        SW_TRY_DONE();

        r = 0; gle = GLE_SENTINEL;
        SetLastError(GLE_SENTINEL);
        SW_TRY_BEGIN();
            r = g_u32.SendMessageW(hm, WM_GETTEXTLENGTH, 0, 0);
            gle = GetLastError();
        SW_TRY_END();
        fmt_gle(gles, sizeof(gles), gle);
        snprintf(ret_s, sizeof(ret_s), "ret=%ld", (long)r);
        snprintf(aux_s, sizeof(aux_s), "gle=%s", gles);
        emit4("msg.send.gettextlen", _exc, _exc_code, ret_s, aux_s, "mut=0");
        SW_TRY_DONE();

        static const struct { const char *name; WPARAM cap; } gtcases[3] = {
            { "gettext_0",  0u  },
            { "gettext_4",  4u  },
            { "gettext_32", 32u }
        };
        for (int i = 0; i < 3; i++) {
            WCHAR wbuf[32];
            memset(wbuf, FILL_BYTE, sizeof(wbuf));
            r = 0; gle = GLE_SENTINEL;
            snprintf(key, sizeof(key), "msg.send.%s", gtcases[i].name);
            SetLastError(GLE_SENTINEL);
            SW_TRY_BEGIN();
                r = g_u32.SendMessageW(hm, WM_GETTEXT, gtcases[i].cap, (LPARAM)wbuf);
                gle = GetLastError();
            SW_TRY_END();
            fmt_gle(gles, sizeof(gles), gle);
            int mut = buf_mutated((const unsigned char *)wbuf, sizeof(wbuf), FILL_BYTE);
            char asc[36];
            size_t n = 0;
            if (gtcases[i].cap > 0 && mut) {
                for (; n < 31 && wbuf[n] != 0 && wbuf[n] < 128; n++) asc[n] = (char)wbuf[n];
            }
            asc[n] = 0;
            snprintf(ret_s, sizeof(ret_s), "ret=%ld", (long)r);
            snprintf(aux_s, sizeof(aux_s), "gle=%s", gles);
            snprintf(mut_s, sizeof(mut_s), "mut=%d;s=%s", mut, asc[0] ? asc : "-");
            emit4(key, _exc, _exc_code, ret_s, aux_s, mut_s);
            SW_TRY_DONE();
        }

        /* WM_CLOSE intercepted */
        g_wm_close_seen = 0;
        r = -1; gle = GLE_SENTINEL;
        SetLastError(GLE_SENTINEL);
        SW_TRY_BEGIN();
            r = g_u32.SendMessageW(hm, WM_CLOSE, 0, 0);
            gle = GetLastError();
        SW_TRY_END();
        fmt_gle(gles, sizeof(gles), gle);
        snprintf(ret_s, sizeof(ret_s), "ret=%ld", (long)r);
        snprintf(aux_s, sizeof(aux_s), "gle=%s", gles);
        snprintf(mut_s, sizeof(mut_s), "seen=%d;isw=%d", (int)g_wm_close_seen,
                 g_u32.IsWindow ? (g_u32.IsWindow(hm) != 0) : -1);
        emit4("msg.send.wm_close", _exc, _exc_code, ret_s, aux_s, mut_s);
        SW_TRY_DONE();
    }

    if (g_u32.SendMessageTimeoutW) {
        static const struct {
            const char *name; int bad; UINT msg; WPARAM wp; LPARAM lp; UINT fl; UINT to; int null_res;
        } tcases[] = {
            { "ok",        0, WM_USER + 1, 0u, 0, SMTO_NORMAL,      50u, 0 },
            { "zero_to",   0, WM_USER + 2, 7u, 8, SMTO_ABORTIFHUNG,  0u, 0 },
            { "null_res",  0, WM_USER + 1, 0u, 0, SMTO_NORMAL,      50u, 1 },
            { "bad_flags", 0, WM_NULL,     0u, 0, 0xFFFFu,          10u, 0 },
            { "bad_hwnd",  1, WM_NULL,     0u, 0, SMTO_NORMAL,      10u, 0 }
        };
        char key[96];
        for (size_t i = 0; i < sizeof(tcases) / sizeof(tcases[0]); i++) {
            DWORD_PTR res = 0xCAFEu;
            LRESULT ok = 0;
            DWORD gle = GLE_SENTINEL;
            snprintf(key, sizeof(key), "msg.smto.%s", tcases[i].name);
            SetLastError(GLE_SENTINEL);
            SW_TRY_BEGIN();
                ok = g_u32.SendMessageTimeoutW(tcases[i].bad ? h_bad : hm, tcases[i].msg,
                                               tcases[i].wp, tcases[i].lp, tcases[i].fl, tcases[i].to,
                                               tcases[i].null_res ? NULL : &res);
                gle = GetLastError();
            SW_TRY_END();
            fmt_gle(gles, sizeof(gles), gle);
            snprintf(ret_s, sizeof(ret_s), "ok=%d", ok != 0);
            snprintf(aux_s, sizeof(aux_s), "gle=%s", gles);
            snprintf(mut_s, sizeof(mut_s), "res=0x%lx", (unsigned long)res);
            emit4(key, _exc, _exc_code, ret_s, aux_s, mut_s);
            SW_TRY_DONE();
        }
    }

    /* 2d. SetPropW / GetPropW / RemovePropW */
    if (g_u32.SetPropW && g_u32.GetPropW && g_u32.RemovePropW) {
        enum { OP_SET = 0, OP_GET = 1, OP_REM = 2 };
        typedef struct { const char *name; int op; int hkind; const WCHAR *pname; uintptr_t val; } PropCase;
        const PropCase pcases[] = {
            { "set_str",       OP_SET, 0, L"Sweep9PropA",                 0x1234u },
            { "get_str_exact", OP_GET, 0, L"Sweep9PropA",                 0u      },
            { "get_str_case",  OP_GET, 0, L"sweep9propa",                 0u      },
            { "set_str_ow",    OP_SET, 0, L"Sweep9PropA",                 0x5678u },
            { "get_str_ow",    OP_GET, 0, L"Sweep9PropA",                 0u      },
            { "get_missing",   OP_GET, 0, L"Sweep9NoSuch",                0u      },
            { "rem_str",       OP_REM, 0, L"Sweep9PropA",                 0u      },
            { "rem_str_again", OP_REM, 0, L"Sweep9PropA",                 0u      },
            { "set_atom",      OP_SET, 0, (const WCHAR *)(uintptr_t)0x1234u, 0x2468u },
            { "get_atom",      OP_GET, 0, (const WCHAR *)(uintptr_t)0x1234u, 0u      },
            { "rem_atom",      OP_REM, 0, (const WCHAR *)(uintptr_t)0x1234u, 0u      },
            { "set_null_name", OP_SET, 0, NULL,                           0x1111u },
            { "set_null_hwnd", OP_SET, 1, L"P",                           0x1111u },
            { "get_null_hwnd", OP_GET, 1, L"P",                           0u      },
            { "rem_null_hwnd", OP_REM, 1, L"P",                           0u      },
            { "set_bad_hwnd",  OP_SET, 2, L"P",                           0x1111u },
            { "get_bad_hwnd",  OP_GET, 2, L"P",                           0u      },
            { "rem_bad_hwnd",  OP_REM, 2, L"P",                           0u      }
        };
        char key[96];
        for (size_t i = 0; i < sizeof(pcases) / sizeof(pcases[0]); i++) {
            HWND h = (pcases[i].hkind == 0) ? hm : ((pcases[i].hkind == 1) ? NULL : h_bad);
            DWORD gle = GLE_SENTINEL;
            uintptr_t out = 0;
            snprintf(key, sizeof(key), "prop.%s", pcases[i].name);
            SetLastError(GLE_SENTINEL);
            SW_TRY_BEGIN();
                if (pcases[i].op == OP_SET) out = (uintptr_t)(g_u32.SetPropW(h, pcases[i].pname, (HANDLE)pcases[i].val) != 0);
                else if (pcases[i].op == OP_GET) out = (uintptr_t)g_u32.GetPropW(h, pcases[i].pname);
                else out = (uintptr_t)g_u32.RemovePropW(h, pcases[i].pname);
                gle = GetLastError();
            SW_TRY_END();
            fmt_gle(gles, sizeof(gles), gle);
            if (pcases[i].op == OP_SET) snprintf(ret_s, sizeof(ret_s), "ok=%lu", (unsigned long)out);
            else snprintf(ret_s, sizeof(ret_s), "val=0x%lx", (unsigned long)out);
            snprintf(aux_s, sizeof(aux_s), "gle=%s", gles);
            emit4(key, _exc, _exc_code, ret_s, aux_s, "mut=0");
            SW_TRY_DONE();
        }
    }

    g_u32.DestroyWindow(hm);
}

/* =========================================================================
 * Section 3: User32 Menus
 * ========================================================================= */
static void probe_sec3_menus(void)
{
    if (!g_u32.CreateMenu || !g_u32.CreatePopupMenu || !g_u32.InsertMenuItemW ||
        !g_u32.GetMenuItemCount || !g_u32.GetMenuItemInfoW || !g_u32.SetMenuItemInfoW ||
        !g_u32.CheckMenuItem || !g_u32.EnableMenuItem || !g_u32.DeleteMenu ||
        !g_u32.RemoveMenu || !g_u32.DestroyMenu) return;

    char ret_s[64], aux_s[128], mut_s[128], gles[32];
    HMENU hbad = (HMENU)SW_BAD_HANDLE;

    HMENU hm    = g_u32.CreateMenu();
    HMENU hpop  = g_u32.CreatePopupMenu();
    HMENU hsub1 = g_u32.CreatePopupMenu();
    HMENU hsub2 = g_u32.CreatePopupMenu();

    snprintf(ret_s, sizeof(ret_s), "ok=%d/%d", hm != NULL, hpop != NULL);
    snprintf(aux_s, sizeof(aux_s), "cnt=%d/%d", g_u32.GetMenuItemCount(hm), g_u32.GetMenuItemCount(hpop));
    emit4("menu.create", 0, 0, ret_s, aux_s, "mut=0");

    /* Invalid GetMenuItemCount */
    for (int b = 0; b < 2; b++) {
        int c = 0; DWORD gle = GLE_SENTINEL;
        SetLastError(GLE_SENTINEL);
        SW_TRY_BEGIN();
            c = g_u32.GetMenuItemCount(b == 0 ? NULL : hbad);
            gle = GetLastError();
        SW_TRY_END();
        fmt_gle(gles, sizeof(gles), gle);
        snprintf(ret_s, sizeof(ret_s), "cnt=%d", c);
        snprintf(aux_s, sizeof(aux_s), "gle=%s", gles);
        emit4(b == 0 ? "menu.count.null" : "menu.count.bad", _exc, _exc_code, ret_s, aux_s, "mut=0");
        SW_TRY_DONE();
    }

    if (!hm) goto cleanup_menus;

    /* Populate submenus with 1 item each so we can distinguish RemoveMenu vs DeleteMenu */
    if (hsub1) {
        MENUITEMINFOW si;
        WCHAR s1[] = L"Sub1";
        memset(&si, 0, sizeof(si));
        si.cbSize = sizeof(si);
        si.fMask = MIIM_ID | MIIM_STRING;
        si.wID = 301;
        si.dwTypeData = s1;
        g_u32.InsertMenuItemW(hsub1, 0, TRUE, &si);
    }
    if (hsub2) {
        MENUITEMINFOW si;
        WCHAR s2[] = L"Sub2";
        memset(&si, 0, sizeof(si));
        si.cbSize = sizeof(si);
        si.fMask = MIIM_ID | MIIM_STRING;
        si.wID = 302;
        si.dwTypeData = s2;
        g_u32.InsertMenuItemW(hsub2, 0, TRUE, &si);
    }

    /* 3a. InsertMenuItemW */
    {
        WCHAR t1[] = L"ItemOne", t2[] = L"ItemTwo", t3[] = L"ItemAppend", t4[] = L"Item99",
              t5[] = L"Before102", t6[] = L"SubItem1", t7[] = L"SubItem2";
        typedef struct {
            const char *name; HMENU target; UINT item; BOOL bypos; UINT cb; UINT mask;
            UINT id; UINT state; ULONG_PTR data; WCHAR *str; HMENU sub;
        } InsCase;
        const InsCase icases[] = {
            { "pos0",       hm,   0u,        TRUE,  sizeof(MENUITEMINFOW), MIIM_ID|MIIM_STATE|MIIM_DATA|MIIM_STRING,              101, MFS_ENABLED, 0x1111u, t1, NULL  },
            { "pos1",       hm,   1u,        TRUE,  sizeof(MENUITEMINFOW), MIIM_ID|MIIM_STATE|MIIM_DATA|MIIM_STRING,              102, MFS_CHECKED, 0x2222u, t2, NULL  },
            { "pos_neg1",   hm,   (UINT)-1,  TRUE,  sizeof(MENUITEMINFOW), MIIM_ID|MIIM_STATE|MIIM_DATA|MIIM_STRING,              103, MFS_ENABLED, 0x3333u, t3, NULL  },
            { "pos99",      hm,   99u,       TRUE,  sizeof(MENUITEMINFOW), MIIM_ID|MIIM_STATE|MIIM_DATA|MIIM_STRING,              104, MFS_ENABLED, 0x4444u, t4, NULL  },
            { "bycmd102",   hm,   102u,      FALSE, sizeof(MENUITEMINFOW), MIIM_ID|MIIM_STATE|MIIM_DATA|MIIM_STRING,              105, MFS_ENABLED, 0x5555u, t5, NULL  },
            { "sub1",       hm,   (UINT)-1,  TRUE,  sizeof(MENUITEMINFOW), MIIM_ID|MIIM_SUBMENU|MIIM_STRING,                      201, 0,           0u,      t6, hsub1 },
            { "sub2",       hm,   (UINT)-1,  TRUE,  sizeof(MENUITEMINFOW), MIIM_ID|MIIM_SUBMENU|MIIM_STRING,                      202, 0,           0u,      t7, hsub2 },
            { "bad_cb0",    hm,   0u,        TRUE,  0u,                    MIIM_ID,                                               199, 0,           0u,      NULL, NULL },
            { "bad_cb4",    hm,   0u,        TRUE,  4u,                    MIIM_ID,                                               199, 0,           0u,      NULL, NULL },
            { "bad_hmenu",  hbad, 0u,        TRUE,  sizeof(MENUITEMINFOW), MIIM_ID,                                               199, 0,           0u,      NULL, NULL },
            { "null_hmenu", NULL, 0u,        TRUE,  sizeof(MENUITEMINFOW), MIIM_ID,                                               199, 0,           0u,      NULL, NULL }
        };
        char key[96];
        for (size_t i = 0; i < sizeof(icases) / sizeof(icases[0]); i++) {
            MENUITEMINFOW mi;
            memset(&mi, 0, sizeof(mi));
            mi.cbSize = icases[i].cb;
            mi.fMask = icases[i].mask;
            mi.wID = icases[i].id;
            mi.fState = icases[i].state;
            mi.dwItemData = icases[i].data;
            mi.dwTypeData = icases[i].str;
            mi.hSubMenu = icases[i].sub;
            BOOL ok = FALSE;
            DWORD gle = GLE_SENTINEL;
            snprintf(key, sizeof(key), "menu.ins.%s", icases[i].name);
            SetLastError(GLE_SENTINEL);
            SW_TRY_BEGIN();
                ok = g_u32.InsertMenuItemW(icases[i].target, icases[i].item, icases[i].bypos, &mi);
                gle = GetLastError();
            SW_TRY_END();
            fmt_gle(gles, sizeof(gles), gle);
            snprintf(ret_s, sizeof(ret_s), "ok=%d", ok != 0);
            snprintf(aux_s, sizeof(aux_s), "gle=%s", gles);
            snprintf(mut_s, sizeof(mut_s), "cnt=%d", g_u32.GetMenuItemCount(hm));
            emit4(key, _exc, _exc_code, ret_s, aux_s, mut_s);
            SW_TRY_DONE();
        }
    }

    /* 3b. GetMenuItemInfoW */
    {
        WCHAR buf[32];
        MENUITEMINFOW mi;
        BOOL ok; DWORD gle;

        /* By position 0 full */
        memset(&mi, 0, sizeof(mi)); memset(buf, 0, sizeof(buf));
        mi.cbSize = sizeof(mi);
        mi.fMask = MIIM_ID | MIIM_STATE | MIIM_DATA | MIIM_STRING | MIIM_FTYPE;
        mi.dwTypeData = buf; mi.cch = 32;
        ok = FALSE; gle = GLE_SENTINEL;
        SetLastError(GLE_SENTINEL);
        SW_TRY_BEGIN();
            ok = g_u32.GetMenuItemInfoW(hm, 0, TRUE, &mi);
            gle = GetLastError();
        SW_TRY_END();
        fmt_gle(gles, sizeof(gles), gle);
        snprintf(ret_s, sizeof(ret_s), "ok=%d", ok != 0);
        snprintf(aux_s, sizeof(aux_s), "id=%u;st=0x%x;d=0x%lx", mi.wID, mi.fState, (unsigned long)mi.dwItemData);
        snprintf(mut_s, sizeof(mut_s), "cch=%u;ft=0x%x", mi.cch, mi.fType);
        emit4("menu.get.pos0_full", _exc, _exc_code, ret_s, aux_s, mut_s);
        SW_TRY_DONE();

        /* By command 102 */
        memset(&mi, 0, sizeof(mi));
        mi.cbSize = sizeof(mi);
        mi.fMask = MIIM_ID | MIIM_STATE | MIIM_DATA;
        ok = FALSE; gle = GLE_SENTINEL;
        SetLastError(GLE_SENTINEL);
        SW_TRY_BEGIN();
            ok = g_u32.GetMenuItemInfoW(hm, 102, FALSE, &mi);
            gle = GetLastError();
        SW_TRY_END();
        fmt_gle(gles, sizeof(gles), gle);
        snprintf(ret_s, sizeof(ret_s), "ok=%d", ok != 0);
        snprintf(aux_s, sizeof(aux_s), "id=%u;st=0x%x;d=0x%lx", mi.wID, mi.fState, (unsigned long)mi.dwItemData);
        emit4("menu.get.cmd102", _exc, _exc_code, ret_s, aux_s, "mut=0");
        SW_TRY_DONE();

        /* String length query (dwTypeData=NULL, cch=0) */
        memset(&mi, 0, sizeof(mi));
        mi.cbSize = sizeof(mi);
        mi.fMask = MIIM_STRING;
        ok = FALSE; gle = GLE_SENTINEL;
        SetLastError(GLE_SENTINEL);
        SW_TRY_BEGIN();
            ok = g_u32.GetMenuItemInfoW(hm, 101, FALSE, &mi);
            gle = GetLastError();
        SW_TRY_END();
        fmt_gle(gles, sizeof(gles), gle);
        snprintf(ret_s, sizeof(ret_s), "ok=%d", ok != 0);
        snprintf(aux_s, sizeof(aux_s), "gle=%s", gles);
        snprintf(mut_s, sizeof(mut_s), "cch=%u", mi.cch);
        emit4("menu.get.str_lenquery", _exc, _exc_code, ret_s, aux_s, mut_s);
        SW_TRY_DONE();

        /* String truncated readback (cch=4) */
        memset(&mi, 0, sizeof(mi)); memset(buf, 0, sizeof(buf));
        mi.cbSize = sizeof(mi);
        mi.fMask = MIIM_STRING;
        mi.dwTypeData = buf; mi.cch = 4;
        ok = FALSE; gle = GLE_SENTINEL;
        SetLastError(GLE_SENTINEL);
        SW_TRY_BEGIN();
            ok = g_u32.GetMenuItemInfoW(hm, 101, FALSE, &mi);
            gle = GetLastError();
        SW_TRY_END();
        fmt_gle(gles, sizeof(gles), gle);
        char asc[16];
        size_t k = 0;
        for (; k < 15 && buf[k] && buf[k] < 128; k++) asc[k] = (char)buf[k];
        asc[k] = 0;
        snprintf(ret_s, sizeof(ret_s), "ok=%d", ok != 0);
        snprintf(aux_s, sizeof(aux_s), "cch=%u", mi.cch);
        snprintf(mut_s, sizeof(mut_s), "s=%s", asc[0] ? asc : "-");
        emit4("menu.get.str_trunc", _exc, _exc_code, ret_s, aux_s, mut_s);
        SW_TRY_DONE();

        /* Submenu check */
        memset(&mi, 0, sizeof(mi));
        mi.cbSize = sizeof(mi);
        mi.fMask = MIIM_SUBMENU;
        ok = FALSE; gle = GLE_SENTINEL;
        SetLastError(GLE_SENTINEL);
        SW_TRY_BEGIN();
            ok = g_u32.GetMenuItemInfoW(hm, 201, FALSE, &mi);
            gle = GetLastError();
        SW_TRY_END();
        snprintf(ret_s, sizeof(ret_s), "ok=%d", ok != 0);
        snprintf(aux_s, sizeof(aux_s), "match=%d", mi.hSubMenu == hsub1);
        emit4("menu.get.submenu", _exc, _exc_code, ret_s, aux_s, "mut=0");
        SW_TRY_DONE();

        /* Error cases: oob pos99, missing cmd9999, bad cbSize, bad HMENU */
        const struct { const char *name; HMENU target; UINT item; BOOL bypos; UINT cb; } gerr[] = {
            { "oob_pos99",   hm,   99u,   TRUE,  sizeof(MENUITEMINFOW) },
            { "missing_cmd", hm,   9999u, FALSE, sizeof(MENUITEMINFOW) },
            { "bad_cb0",     hm,   0u,    TRUE,  0u },
            { "bad_hmenu",   hbad, 0u,    TRUE,  sizeof(MENUITEMINFOW) }
        };
        char key[96];
        for (size_t i = 0; i < sizeof(gerr) / sizeof(gerr[0]); i++) {
            memset(&mi, 0, sizeof(mi));
            mi.cbSize = gerr[i].cb;
            mi.fMask = MIIM_ID;
            ok = FALSE; gle = GLE_SENTINEL;
            snprintf(key, sizeof(key), "menu.get.%s", gerr[i].name);
            SetLastError(GLE_SENTINEL);
            SW_TRY_BEGIN();
                ok = g_u32.GetMenuItemInfoW(gerr[i].target, gerr[i].item, gerr[i].bypos, &mi);
                gle = GetLastError();
            SW_TRY_END();
            fmt_gle(gles, sizeof(gles), gle);
            snprintf(ret_s, sizeof(ret_s), "ok=%d", ok != 0);
            snprintf(aux_s, sizeof(aux_s), "gle=%s", gles);
            emit4(key, _exc, _exc_code, ret_s, aux_s, "mut=0");
            SW_TRY_DONE();
        }
    }

    /* 3c. SetMenuItemInfoW */
    {
        WCHAR rn[] = L"Renamed";
        MENUITEMINFOW mi;
        BOOL ok; DWORD gle;
        memset(&mi, 0, sizeof(mi));
        mi.cbSize = sizeof(mi);
        mi.fMask = MIIM_STATE | MIIM_DATA | MIIM_STRING;
        mi.fState = MFS_DISABLED;
        mi.dwItemData = 0x9999u;
        mi.dwTypeData = rn;
        ok = FALSE; gle = GLE_SENTINEL;
        SetLastError(GLE_SENTINEL);
        SW_TRY_BEGIN();
            ok = g_u32.SetMenuItemInfoW(hm, 101, FALSE, &mi);
            gle = GetLastError();
        SW_TRY_END();
        fmt_gle(gles, sizeof(gles), gle);
        MENUITEMINFOW q;
        memset(&q, 0, sizeof(q));
        q.cbSize = sizeof(q);
        q.fMask = MIIM_STATE | MIIM_DATA;
        g_u32.GetMenuItemInfoW(hm, 101, FALSE, &q);
        snprintf(ret_s, sizeof(ret_s), "ok=%d", ok != 0);
        snprintf(aux_s, sizeof(aux_s), "gle=%s", gles);
        snprintf(mut_s, sizeof(mut_s), "st=0x%x;d=0x%lx", q.fState, (unsigned long)q.dwItemData);
        emit4("menu.set.cmd101", _exc, _exc_code, ret_s, aux_s, mut_s);
        SW_TRY_DONE();

        const struct { const char *name; HMENU target; UINT item; UINT cb; } serr[] = {
            { "missing_cmd", hm,   9999u, sizeof(MENUITEMINFOW) },
            { "bad_cb4",     hm,   101u,  4u },
            { "bad_hmenu",   hbad, 101u,  sizeof(MENUITEMINFOW) }
        };
        char key[96];
        for (size_t i = 0; i < sizeof(serr) / sizeof(serr[0]); i++) {
            memset(&mi, 0, sizeof(mi));
            mi.cbSize = serr[i].cb;
            mi.fMask = MIIM_DATA;
            mi.dwItemData = 1;
            ok = FALSE; gle = GLE_SENTINEL;
            snprintf(key, sizeof(key), "menu.set.%s", serr[i].name);
            SetLastError(GLE_SENTINEL);
            SW_TRY_BEGIN();
                ok = g_u32.SetMenuItemInfoW(serr[i].target, serr[i].item, FALSE, &mi);
                gle = GetLastError();
            SW_TRY_END();
            fmt_gle(gles, sizeof(gles), gle);
            snprintf(ret_s, sizeof(ret_s), "ok=%d", ok != 0);
            snprintf(aux_s, sizeof(aux_s), "gle=%s", gles);
            emit4(key, _exc, _exc_code, ret_s, aux_s, "mut=0");
            SW_TRY_DONE();
        }
    }

    /* 3d. CheckMenuItem & EnableMenuItem */
    {
        const struct { const char *name; HMENU t; UINT id; UINT fl; } ccases[] = {
            { "cmd103_on",  hm,   103u,  MF_BYCOMMAND  | MF_CHECKED   },
            { "cmd103_off", hm,   103u,  MF_BYCOMMAND  | MF_UNCHECKED },
            { "pos0_on",    hm,   0u,    MF_BYPOSITION | MF_CHECKED   },
            { "missing",    hm,   9999u, MF_BYCOMMAND  | MF_CHECKED   },
            { "bad_hmenu",  hbad, 103u,  MF_BYCOMMAND  | MF_CHECKED   }
        };
        char key[96];
        for (size_t i = 0; i < sizeof(ccases) / sizeof(ccases[0]); i++) {
            DWORD r = 0, gle = GLE_SENTINEL;
            snprintf(key, sizeof(key), "menu.check.%s", ccases[i].name);
            SetLastError(GLE_SENTINEL);
            SW_TRY_BEGIN();
                r = g_u32.CheckMenuItem(ccases[i].t, ccases[i].id, ccases[i].fl);
                gle = GetLastError();
            SW_TRY_END();
            fmt_gle(gles, sizeof(gles), gle);
            snprintf(ret_s, sizeof(ret_s), "ret=0x%lx", (unsigned long)r);
            snprintf(aux_s, sizeof(aux_s), "gle=%s", gles);
            emit4(key, _exc, _exc_code, ret_s, aux_s, "mut=0");
            SW_TRY_DONE();
        }

        const struct { const char *name; HMENU t; UINT id; UINT fl; } ecases[] = {
            { "cmd103_gray", hm,   103u,  MF_BYCOMMAND  | MF_GRAYED   },
            { "cmd103_dis",  hm,   103u,  MF_BYCOMMAND  | MF_DISABLED },
            { "cmd103_en",   hm,   103u,  MF_BYCOMMAND  | MF_ENABLED  },
            { "pos0_en",     hm,   0u,    MF_BYPOSITION | MF_ENABLED  },
            { "missing",     hm,   9999u, MF_BYCOMMAND  | MF_GRAYED   },
            { "bad_hmenu",   hbad, 103u,  MF_BYCOMMAND  | MF_GRAYED   }
        };
        for (size_t i = 0; i < sizeof(ecases) / sizeof(ecases[0]); i++) {
            BOOL r = 0;
            DWORD gle = GLE_SENTINEL;
            snprintf(key, sizeof(key), "menu.enable.%s", ecases[i].name);
            SetLastError(GLE_SENTINEL);
            SW_TRY_BEGIN();
                r = g_u32.EnableMenuItem(ecases[i].t, ecases[i].id, ecases[i].fl);
                gle = GetLastError();
            SW_TRY_END();
            fmt_gle(gles, sizeof(gles), gle);
            snprintf(ret_s, sizeof(ret_s), "ret=%d", (int)r);
            snprintf(aux_s, sizeof(aux_s), "gle=%s", gles);
            emit4(key, _exc, _exc_code, ret_s, aux_s, "mut=0");
            SW_TRY_DONE();
        }
    }

    /* 3e. RemoveMenu vs DeleteMenu (submenu preservation vs destruction) */
    {
        BOOL ok = FALSE; DWORD gle = GLE_SENTINEL;
        SetLastError(GLE_SENTINEL);
        SW_TRY_BEGIN();
            ok = g_u32.RemoveMenu(hm, 201, MF_BYCOMMAND);
            gle = GetLastError();
        SW_TRY_END();
        fmt_gle(gles, sizeof(gles), gle);
        int sub1_cnt = hsub1 ? g_u32.GetMenuItemCount(hsub1) : -1;
        snprintf(ret_s, sizeof(ret_s), "ok=%d", ok != 0);
        snprintf(aux_s, sizeof(aux_s), "gle=%s", gles);
        snprintf(mut_s, sizeof(mut_s), "cnt=%d;sub=%d", g_u32.GetMenuItemCount(hm), sub1_cnt);
        emit4("menu.remove.sub1", _exc, _exc_code, ret_s, aux_s, mut_s);
        SW_TRY_DONE();
        if (hsub1) { g_u32.DestroyMenu(hsub1); hsub1 = NULL; }

        ok = FALSE; gle = GLE_SENTINEL;
        SetLastError(GLE_SENTINEL);
        SW_TRY_BEGIN();
            ok = g_u32.DeleteMenu(hm, 202, MF_BYCOMMAND);
            gle = GetLastError();
        SW_TRY_END();
        fmt_gle(gles, sizeof(gles), gle);
        int sub2_cnt = hsub2 ? g_u32.GetMenuItemCount(hsub2) : -1;
        if (ok) hsub2 = NULL; /* Destroyed by DeleteMenu */
        snprintf(ret_s, sizeof(ret_s), "ok=%d", ok != 0);
        snprintf(aux_s, sizeof(aux_s), "gle=%s", gles);
        snprintf(mut_s, sizeof(mut_s), "cnt=%d;sub=%d", g_u32.GetMenuItemCount(hm), sub2_cnt);
        emit4("menu.delete.sub2", _exc, _exc_code, ret_s, aux_s, mut_s);
        SW_TRY_DONE();

        const struct { const char *name; int is_del; HMENU t; UINT id; UINT fl; } dcases[] = {
            { "delete.pos0",     1, hm,   0u,    MF_BYPOSITION },
            { "delete.missing",  1, hm,   9999u, MF_BYCOMMAND  },
            { "remove.missing",  0, hm,   9999u, MF_BYCOMMAND  },
            { "delete.bad_hm",   1, hbad, 0u,    MF_BYPOSITION },
            { "remove.bad_hm",   0, hbad, 0u,    MF_BYPOSITION }
        };
        char key[96];
        for (size_t i = 0; i < sizeof(dcases) / sizeof(dcases[0]); i++) {
            ok = FALSE; gle = GLE_SENTINEL;
            snprintf(key, sizeof(key), "menu.%s", dcases[i].name);
            SetLastError(GLE_SENTINEL);
            SW_TRY_BEGIN();
                ok = dcases[i].is_del ? g_u32.DeleteMenu(dcases[i].t, dcases[i].id, dcases[i].fl)
                                      : g_u32.RemoveMenu(dcases[i].t, dcases[i].id, dcases[i].fl);
                gle = GetLastError();
            SW_TRY_END();
            fmt_gle(gles, sizeof(gles), gle);
            snprintf(ret_s, sizeof(ret_s), "ok=%d", ok != 0);
            snprintf(aux_s, sizeof(aux_s), "gle=%s", gles);
            snprintf(mut_s, sizeof(mut_s), "cnt=%d", g_u32.GetMenuItemCount(hm));
            emit4(key, _exc, _exc_code, ret_s, aux_s, mut_s);
            SW_TRY_DONE();
        }
    }

cleanup_menus:
    {
        const struct { const char *name; HMENU t; } xcases[4] = {
            { "valid", hm   },
            { "popup", hpop },
            { "null",  NULL },
            { "bad",   hbad }
        };
        char key[96];
        for (int i = 0; i < 4; i++) {
            BOOL ok = FALSE; DWORD gle = GLE_SENTINEL;
            snprintf(key, sizeof(key), "menu.destroy.%s", xcases[i].name);
            SetLastError(GLE_SENTINEL);
            SW_TRY_BEGIN();
                ok = g_u32.DestroyMenu(xcases[i].t);
                gle = GetLastError();
            SW_TRY_END();
            fmt_gle(gles, sizeof(gles), gle);
            snprintf(ret_s, sizeof(ret_s), "ok=%d", ok != 0);
            snprintf(aux_s, sizeof(aux_s), "gle=%s", gles);
            emit4(key, _exc, _exc_code, ret_s, aux_s, "mut=0");
            SW_TRY_DONE();
        }
        if (hsub1) g_u32.DestroyMenu(hsub1);
        if (hsub2) g_u32.DestroyMenu(hsub2);
    }
}

/* =========================================================================
 * Section 4: GDI32 Regions (100% deterministic geometry)
 * ========================================================================= */
static void probe_sec4_regions(void)
{
    if (!g_gdi.CreateRectRgn || !g_gdi.CombineRgn || !g_gdi.GetRgnBox || !g_gdi.DeleteObject) return;

    char key[96], ret_s[64], aux_s[128], mut_s[128], gles[32];
    HRGN hbad = (HRGN)SW_BAD_HANDLE;

    /* 4a. CreateRectRgn, CreateEllipticRgn, CreateRoundRectRgn, CreatePolygonRgn */
    {
        static const struct { const char *name; int l, t, r, b; } rcases[] = {
            { "rect_norm",     10, 20, 50, 60 },
            { "rect_empty_w",  10, 20, 10, 60 },
            { "rect_empty_h",  10, 20, 50, 20 },
            { "rect_zero",      0,  0,  0,  0 },
            { "rect_inverted", 50, 60, 10, 20 }
        };
        for (size_t i = 0; i < sizeof(rcases) / sizeof(rcases[0]); i++) {
            HRGN r = NULL; RECT bx = {0,0,0,0}; int br = 0; DWORD gle = GLE_SENTINEL;
            snprintf(key, sizeof(key), "rgn.create.%s", rcases[i].name);
            SetLastError(GLE_SENTINEL);
            SW_TRY_BEGIN();
                r = g_gdi.CreateRectRgn(rcases[i].l, rcases[i].t, rcases[i].r, rcases[i].b);
                gle = GetLastError();
            SW_TRY_END();
            if (r) { br = g_gdi.GetRgnBox(r, &bx); g_gdi.DeleteObject(r); }
            fmt_gle(gles, sizeof(gles), gle);
            snprintf(ret_s, sizeof(ret_s), "ok=%d;bt=%d", r != NULL, br);
            snprintf(aux_s, sizeof(aux_s), "gle=%s", gles);
            snprintf(mut_s, sizeof(mut_s), "box=%ld,%ld,%ld,%ld", (long)bx.left, (long)bx.top, (long)bx.right, (long)bx.bottom);
            emit4(key, _exc, _exc_code, ret_s, aux_s, mut_s);
            SW_TRY_DONE();
        }
    }
    if (g_gdi.CreateEllipticRgn) {
        static const struct { const char *name; int l, t, r, b; } ecases[] = {
            { "ellip_norm",  0, 0, 20, 20 },
            { "ellip_empty", 0, 0,  0,  0 },
            { "ellip_small", 0, 0,  2,  2 },
            { "ellip_inv",  20,20,  0,  0 }
        };
        for (size_t i = 0; i < sizeof(ecases) / sizeof(ecases[0]); i++) {
            HRGN r = NULL; RECT bx = {0,0,0,0}; int br = 0;
            snprintf(key, sizeof(key), "rgn.create.%s", ecases[i].name);
            SW_TRY_BEGIN();
                r = g_gdi.CreateEllipticRgn(ecases[i].l, ecases[i].t, ecases[i].r, ecases[i].b);
            SW_TRY_END();
            if (r) { br = g_gdi.GetRgnBox(r, &bx); g_gdi.DeleteObject(r); }
            snprintf(ret_s, sizeof(ret_s), "ok=%d;bt=%d", r != NULL, br);
            snprintf(mut_s, sizeof(mut_s), "box=%ld,%ld,%ld,%ld", (long)bx.left, (long)bx.top, (long)bx.right, (long)bx.bottom);
            emit4(key, _exc, _exc_code, ret_s, "-", mut_s);
            SW_TRY_DONE();
        }
    }
    if (g_gdi.CreateRoundRectRgn) {
        static const struct { const char *name; int l, t, r, b, w, h; } rrcases[] = {
            { "round_norm",  0, 0, 40, 30, 8, 8 },
            { "round_empty", 0, 0,  0,  0, 4, 4 }
        };
        for (size_t i = 0; i < sizeof(rrcases) / sizeof(rrcases[0]); i++) {
            HRGN r = NULL; RECT bx = {0,0,0,0}; int br = 0;
            snprintf(key, sizeof(key), "rgn.create.%s", rrcases[i].name);
            SW_TRY_BEGIN();
                r = g_gdi.CreateRoundRectRgn(rrcases[i].l, rrcases[i].t, rrcases[i].r, rrcases[i].b, rrcases[i].w, rrcases[i].h);
            SW_TRY_END();
            if (r) { br = g_gdi.GetRgnBox(r, &bx); g_gdi.DeleteObject(r); }
            snprintf(ret_s, sizeof(ret_s), "ok=%d;bt=%d", r != NULL, br);
            snprintf(mut_s, sizeof(mut_s), "box=%ld,%ld,%ld,%ld", (long)bx.left, (long)bx.top, (long)bx.right, (long)bx.bottom);
            emit4(key, _exc, _exc_code, ret_s, "-", mut_s);
            SW_TRY_DONE();
        }
    }
    if (g_gdi.CreatePolygonRgn && g_gdi.PtInRegion) {
        static const POINT tri[3] = { {0, 0}, {20, 0}, {10, 20} };
        /* Self-intersecting 5-point pentagram centered at (20, 20): center is OUT for ALTERNATE, IN for WINDING */
        static const POINT star[5] = { {20, 0}, {32, 38}, {0, 14}, {40, 14}, {8, 38} };
        const struct { const char *name; const POINT *pts; int cnt; int mode; int cx, cy; } pcases[] = {
            { "poly_tri_alt",    tri,  3, ALTERNATE, 10, 5  },
            { "poly_tri_wind",   tri,  3, WINDING,   10, 5  },
            { "poly_star_alt",   star, 5, ALTERNATE, 20, 20 },
            { "poly_star_wind",  star, 5, WINDING,   20, 20 },
            { "poly_cnt0",       tri,  0, ALTERNATE,  0, 0  },
            { "poly_cnt1",       tri,  1, ALTERNATE,  0, 0  },
            { "poly_cnt2",       tri,  2, ALTERNATE,  0, 0  },
            { "poly_badmode0",   tri,  3, 0,          0, 0  },
            { "poly_badmode99",  tri,  3, 99,         0, 0  }
        };
        for (size_t i = 0; i < sizeof(pcases) / sizeof(pcases[0]); i++) {
            HRGN r = NULL; RECT bx = {0,0,0,0}; int br = 0, pin = -1;
            snprintf(key, sizeof(key), "rgn.create.%s", pcases[i].name);
            SW_TRY_BEGIN();
                r = g_gdi.CreatePolygonRgn(pcases[i].pts, pcases[i].cnt, pcases[i].mode);
            SW_TRY_END();
            if (r) {
                br = g_gdi.GetRgnBox(r, &bx);
                pin = g_gdi.PtInRegion(r, pcases[i].cx, pcases[i].cy) != 0;
                g_gdi.DeleteObject(r);
            }
            snprintf(ret_s, sizeof(ret_s), "ok=%d;bt=%d", r != NULL, br);
            snprintf(aux_s, sizeof(aux_s), "pt=%d", pin);
            snprintf(mut_s, sizeof(mut_s), "box=%ld,%ld,%ld,%ld", (long)bx.left, (long)bx.top, (long)bx.right, (long)bx.bottom);
            emit4(key, _exc, _exc_code, ret_s, aux_s, mut_s);
            SW_TRY_DONE();
        }
    }

    /* 4b. CombineRgn matrix: 7 modes x 4 pairs + invalid handles */
    {
        static const struct { const char *name; int mode; } modes[7] = {
            { "AND",   RGN_AND  }, { "OR",    RGN_OR   }, { "XOR",   RGN_XOR  },
            { "DIFF",  RGN_DIFF }, { "COPY",  RGN_COPY }, { "BAD0",  0        }, { "BAD99", 99 }
        };
        static const struct { const char *name; int a[4]; int b[4]; } pairs[4] = {
            { "disjoint",  { 0, 0, 10, 10 }, { 20, 20, 30, 30 } },
            { "overlap",   { 0, 0, 20, 20 }, { 10, 10, 30, 30 } },
            { "identical", { 0, 0, 20, 20 }, {  0,  0, 20, 20 } },
            { "empty",     { 0, 0, 20, 20 }, {  0,  0,  0,  0 } }
        };
        for (size_t m = 0; m < 7; m++) {
            for (size_t p = 0; p < 4; p++) {
                HRGN dst = g_gdi.CreateRectRgn(0, 0, 1, 1);
                HRGN s1  = g_gdi.CreateRectRgn(pairs[p].a[0], pairs[p].a[1], pairs[p].a[2], pairs[p].a[3]);
                HRGN s2  = g_gdi.CreateRectRgn(pairs[p].b[0], pairs[p].b[1], pairs[p].b[2], pairs[p].b[3]);
                int cr = 0, br = 0;
                RECT bx = {0,0,0,0};
                DWORD gle = GLE_SENTINEL;
                snprintf(key, sizeof(key), "rgn.combine.%s.%s", modes[m].name, pairs[p].name);
                SetLastError(GLE_SENTINEL);
                SW_TRY_BEGIN();
                    cr = g_gdi.CombineRgn(dst, s1, s2, modes[m].mode);
                    gle = GetLastError();
                SW_TRY_END();
                if (dst) br = g_gdi.GetRgnBox(dst, &bx);
                fmt_gle(gles, sizeof(gles), gle);
                snprintf(ret_s, sizeof(ret_s), "ret=%d;bt=%d", cr, br);
                snprintf(aux_s, sizeof(aux_s), "gle=%s", gles);
                snprintf(mut_s, sizeof(mut_s), "box=%ld,%ld,%ld,%ld", (long)bx.left, (long)bx.top, (long)bx.right, (long)bx.bottom);
                emit4(key, _exc, _exc_code, ret_s, aux_s, mut_s);
                SW_TRY_DONE();
                if (dst) g_gdi.DeleteObject(dst);
                if (s1)  g_gdi.DeleteObject(s1);
                if (s2)  g_gdi.DeleteObject(s2);
            }
        }
        /* Handle edge cases */
        HRGN dst = g_gdi.CreateRectRgn(0, 0, 1, 1);
        HRGN s1  = g_gdi.CreateRectRgn(2, 3, 12, 13);
        const struct { const char *name; HRGN d, a, b; int mode; } cedges[] = {
            { "copy_null_s2", dst,  s1,   NULL, RGN_COPY },
            { "and_null_s2",  dst,  s1,   NULL, RGN_AND  },
            { "null_dst",     NULL, s1,   s1,   RGN_COPY },
            { "bad_dst",      hbad, s1,   s1,   RGN_COPY },
            { "bad_s1",       dst,  hbad, s1,   RGN_AND  }
        };
        for (size_t i = 0; i < sizeof(cedges) / sizeof(cedges[0]); i++) {
            int cr = 0; DWORD gle = GLE_SENTINEL;
            snprintf(key, sizeof(key), "rgn.combine.edge.%s", cedges[i].name);
            SetLastError(GLE_SENTINEL);
            SW_TRY_BEGIN();
                cr = g_gdi.CombineRgn(cedges[i].d, cedges[i].a, cedges[i].b, cedges[i].mode);
                gle = GetLastError();
            SW_TRY_END();
            fmt_gle(gles, sizeof(gles), gle);
            snprintf(ret_s, sizeof(ret_s), "ret=%d", cr);
            snprintf(aux_s, sizeof(aux_s), "gle=%s", gles);
            emit4(key, _exc, _exc_code, ret_s, aux_s, "mut=0");
            SW_TRY_DONE();
        }
        if (dst) g_gdi.DeleteObject(dst);
        if (s1)  g_gdi.DeleteObject(s1);
    }

    /* 4c. PtInRegion, RectInRegion, EqualRgn, OffsetRgn, GetRegionData */
    {
        HRGN r_sim   = g_gdi.CreateRectRgn(10, 20, 50, 60);
        HRGN r_sim2  = g_gdi.CreateRectRgn(10, 20, 50, 60);
        HRGN r_diff  = g_gdi.CreateRectRgn(10, 20, 51, 60);
        HRGN r_emp   = g_gdi.CreateRectRgn(0, 0, 0, 0);
        HRGN r_emp2  = g_gdi.CreateRectRgn(5, 5, 5, 5);
        HRGN r_c1    = g_gdi.CreateRectRgn(0, 0, 10, 10);
        HRGN r_c2    = g_gdi.CreateRectRgn(20, 20, 30, 30);
        HRGN r_cplx  = g_gdi.CreateRectRgn(0, 0, 0, 0);
        HRGN r_cplx2 = g_gdi.CreateRectRgn(0, 0, 0, 0);
        g_gdi.CombineRgn(r_cplx, r_c1, r_c2, RGN_OR);
        g_gdi.CombineRgn(r_cplx2, r_c2, r_c1, RGN_OR);

        if (g_gdi.PtInRegion) {
            const struct { const char *name; HRGN r; int x, y; } ptc[] = {
                { "topleft",  r_sim, 10, 20 },
                { "max_in",   r_sim, 49, 59 },
                { "right_ex", r_sim, 50, 59 },
                { "bot_ex",   r_sim, 49, 60 },
                { "left_out", r_sim,  9, 20 },
                { "center",   r_sim, 30, 40 },
                { "empty",    r_emp,  0,  0 },
                { "bad",      hbad,  10, 20 }
            };
            for (size_t i = 0; i < sizeof(ptc) / sizeof(ptc[0]); i++) {
                BOOL ok = FALSE;
                snprintf(key, sizeof(key), "rgn.pt.%s", ptc[i].name);
                SW_TRY_BEGIN();
                    ok = g_gdi.PtInRegion(ptc[i].r, ptc[i].x, ptc[i].y);
                SW_TRY_END();
                snprintf(ret_s, sizeof(ret_s), "ok=%d", ok != 0);
                emit4(key, _exc, _exc_code, ret_s, "-", "mut=0");
                SW_TRY_DONE();
            }
        }

        if (g_gdi.RectInRegion) {
            const struct { const char *name; HRGN r; RECT rc; } rrc[] = {
                { "inside",    r_sim, { 15, 25, 30, 40 } },
                { "partial",   r_sim, {  0,  0, 15, 25 } },
                { "touch_r",   r_sim, { 50, 20, 60, 60 } },
                { "touch_b",   r_sim, { 10, 60, 50, 70 } },
                { "outside",   r_sim, {  0,  0,  5,  5 } },
                { "empty_rc",  r_sim, { 20, 20, 20, 20 } },
                { "empty_rgn", r_emp, {  0,  0, 10, 10 } },
                { "bad",       hbad,  { 15, 25, 30, 40 } }
            };
            for (size_t i = 0; i < sizeof(rrc) / sizeof(rrc[0]); i++) {
                BOOL ok = FALSE;
                snprintf(key, sizeof(key), "rgn.rectin.%s", rrc[i].name);
                SW_TRY_BEGIN();
                    ok = g_gdi.RectInRegion(rrc[i].r, &rrc[i].rc);
                SW_TRY_END();
                snprintf(ret_s, sizeof(ret_s), "ok=%d", ok != 0);
                emit4(key, _exc, _exc_code, ret_s, "-", "mut=0");
                SW_TRY_DONE();
            }
        }

        if (g_gdi.EqualRgn) {
            const struct { const char *name; HRGN a, b; } eqc[] = {
                { "same_sim",  r_sim,  r_sim2  },
                { "diff_sim",  r_sim,  r_diff  },
                { "two_empty", r_emp,  r_emp2  },
                { "same_cplx", r_cplx, r_cplx2 },
                { "sim_empty", r_sim,  r_emp   },
                { "null_sim",  NULL,   r_sim   },
                { "bad_sim",   hbad,   r_sim   }
            };
            for (size_t i = 0; i < sizeof(eqc) / sizeof(eqc[0]); i++) {
                BOOL ok = FALSE;
                snprintf(key, sizeof(key), "rgn.eq.%s", eqc[i].name);
                SW_TRY_BEGIN();
                    ok = g_gdi.EqualRgn(eqc[i].a, eqc[i].b);
                SW_TRY_END();
                snprintf(ret_s, sizeof(ret_s), "ok=%d", ok != 0);
                emit4(key, _exc, _exc_code, ret_s, "-", "mut=0");
                SW_TRY_DONE();
            }
        }

        if (g_gdi.OffsetRgn) {
            const struct { const char *name; HRGN r; int dx, dy; } ofc[] = {
                { "sim_shift", r_sim2,  5, -3 },
                { "sim_zero",  r_sim2,  0,  0 },
                { "empty",     r_emp,   5,  5 },
                { "bad",       hbad,    5,  5 }
            };
            for (size_t i = 0; i < sizeof(ofc) / sizeof(ofc[0]); i++) {
                int rt = 0; RECT bx = {0,0,0,0};
                snprintf(key, sizeof(key), "rgn.offset.%s", ofc[i].name);
                SW_TRY_BEGIN();
                    rt = g_gdi.OffsetRgn(ofc[i].r, ofc[i].dx, ofc[i].dy);
                SW_TRY_END();
                if (ofc[i].r && ofc[i].r != hbad) g_gdi.GetRgnBox(ofc[i].r, &bx);
                snprintf(ret_s, sizeof(ret_s), "ret=%d", rt);
                snprintf(mut_s, sizeof(mut_s), "box=%ld,%ld,%ld,%ld", (long)bx.left, (long)bx.top, (long)bx.right, (long)bx.bottom);
                emit4(key, _exc, _exc_code, ret_s, "-", mut_s);
                SW_TRY_DONE();
            }
        }

        if (g_gdi.GetRegionData) {
            const struct { const char *name; HRGN r; } rdc[] = {
                { "empty",   r_emp  },
                { "simple",  r_sim  },
                { "complex", r_cplx },
                { "bad",     hbad   }
            };
            unsigned char dbuf[256];
            for (size_t i = 0; i < sizeof(rdc) / sizeof(rdc[0]); i++) {
                DWORD sz0 = 0, sz4 = 0, sze = 0;
                /* null0 */
                snprintf(key, sizeof(key), "rgn.data.%s.null0", rdc[i].name);
                SW_TRY_BEGIN();
                    sz0 = g_gdi.GetRegionData(rdc[i].r, 0, NULL);
                SW_TRY_END();
                snprintf(ret_s, sizeof(ret_s), "sz=%lu", (unsigned long)sz0);
                emit4(key, _exc, _exc_code, ret_s, "-", "mut=0");
                SW_TRY_DONE();

                /* buf4 */
                memset(dbuf, FILL_BYTE, sizeof(dbuf));
                snprintf(key, sizeof(key), "rgn.data.%s.buf4", rdc[i].name);
                SW_TRY_BEGIN();
                    sz4 = g_gdi.GetRegionData(rdc[i].r, 4, (LPRGNDATA)dbuf);
                SW_TRY_END();
                snprintf(ret_s, sizeof(ret_s), "sz=%lu", (unsigned long)sz4);
                snprintf(mut_s, sizeof(mut_s), "mut=%d", buf_mutated(dbuf, 4, FILL_BYTE));
                emit4(key, _exc, _exc_code, ret_s, "-", mut_s);
                SW_TRY_DONE();

                /* exact */
                DWORD req = (sz0 > 0 && sz0 <= sizeof(dbuf)) ? sz0 : 64u;
                memset(dbuf, FILL_BYTE, sizeof(dbuf));
                snprintf(key, sizeof(key), "rgn.data.%s.exact", rdc[i].name);
                SW_TRY_BEGIN();
                    sze = g_gdi.GetRegionData(rdc[i].r, req, (LPRGNDATA)dbuf);
                SW_TRY_END();
                snprintf(ret_s, sizeof(ret_s), "sz=%lu", (unsigned long)sze);
                if (sze >= sizeof(RGNDATAHEADER)) {
                    const RGNDATAHEADER *h = (const RGNDATAHEADER *)dbuf;
                    snprintf(aux_s, sizeof(aux_s), "n=%lu;rsz=%lu;t=%lu",
                             (unsigned long)h->nCount, (unsigned long)h->nRgnSize, (unsigned long)h->iType);
                    snprintf(mut_s, sizeof(mut_s), "b=%ld,%ld,%ld,%ld",
                             (long)h->rcBound.left, (long)h->rcBound.top,
                             (long)h->rcBound.right, (long)h->rcBound.bottom);
                } else {
                    snprintf(aux_s, sizeof(aux_s), "-");
                    snprintf(mut_s, sizeof(mut_s), "mut=%d", buf_mutated(dbuf, req, FILL_BYTE));
                }
                emit4(key, _exc, _exc_code, ret_s, aux_s, mut_s);
                SW_TRY_DONE();
            }
        }

        if (r_sim)   g_gdi.DeleteObject(r_sim);
        if (r_sim2)  g_gdi.DeleteObject(r_sim2);
        if (r_diff)  g_gdi.DeleteObject(r_diff);
        if (r_emp)   g_gdi.DeleteObject(r_emp);
        if (r_emp2)  g_gdi.DeleteObject(r_emp2);
        if (r_c1)    g_gdi.DeleteObject(r_c1);
        if (r_c2)    g_gdi.DeleteObject(r_c2);
        if (r_cplx)  g_gdi.DeleteObject(r_cplx);
        if (r_cplx2) g_gdi.DeleteObject(r_cplx2);
    }
}

/* =========================================================================
 * Section 5: Memory DCs, DIBs, Pixels, BitBlt, StretchBlt, AlphaBlend, GetDIBits
 * ========================================================================= */
static void probe_sec5_dc_dib_blt(void)
{
    if (!g_gdi.CreateCompatibleDC || !g_gdi.DeleteDC || !g_gdi.SelectObject || !g_gdi.DeleteObject) return;

    char key[96], ret_s[64], aux_s[128], mut_s[128], gles[32];
    HDC hbad_dc = (HDC)SW_BAD_HANDLE;

    /* 5a. Memory DC Save/Restore, Modes & Clipping */
    HDC dc = g_gdi.CreateCompatibleDC(NULL);
    uint32_t *dc_bits = NULL;
    HBITMAP dc_bmp = make_dib32(32, 32, &dc_bits);
    HGDIOBJ dc_old = (dc && dc_bmp) ? g_gdi.SelectObject(dc, dc_bmp) : NULL;

    if (dc && g_gdi.SaveDC && g_gdi.RestoreDC && g_gdi.SetBkMode && g_gdi.GetBkMode &&
        g_gdi.SetROP2 && g_gdi.GetROP2 && g_gdi.SetMapMode && g_gdi.GetMapMode) {
        snprintf(aux_s, sizeof(aux_s), "mm=%d;bk=%d;r2=%d;sb=%d",
                 g_gdi.GetMapMode(dc), g_gdi.GetBkMode(dc), g_gdi.GetROP2(dc),
                 g_gdi.GetStretchBltMode ? g_gdi.GetStretchBltMode(dc) : -1);
        emit4("dc.defaults", 0, 0, "ok=1", aux_s, "mut=0");

        int s1 = g_gdi.SaveDC(dc);
        g_gdi.SetBkMode(dc, TRANSPARENT);
        g_gdi.SetROP2(dc, R2_XORPEN);
        g_gdi.SetMapMode(dc, MM_LOMETRIC);
        int s2 = g_gdi.SaveDC(dc);
        g_gdi.SetBkMode(dc, OPAQUE);
        g_gdi.SetROP2(dc, R2_NOT);
        g_gdi.SetMapMode(dc, MM_ANISOTROPIC);
        int s3 = g_gdi.SaveDC(dc);
        g_gdi.SetBkMode(dc, TRANSPARENT);
        g_gdi.SetROP2(dc, R2_BLACK);

        snprintf(ret_s, sizeof(ret_s), "s=%d/%d/%d", s1, s2, s3);
        emit4("dc.save.nested", 0, 0, ret_s, "-", "mut=0");

        BOOL r_rel = g_gdi.RestoreDC(dc, -1);
        snprintf(ret_s, sizeof(ret_s), "ok=%d", r_rel != 0);
        snprintf(aux_s, sizeof(aux_s), "mm=%d;bk=%d;r2=%d", g_gdi.GetMapMode(dc), g_gdi.GetBkMode(dc), g_gdi.GetROP2(dc));
        emit4("dc.restore.rel_neg1", 0, 0, ret_s, aux_s, "mut=0");

        BOOL r_abs = g_gdi.RestoreDC(dc, 1);
        snprintf(ret_s, sizeof(ret_s), "ok=%d", r_abs != 0);
        snprintf(aux_s, sizeof(aux_s), "mm=%d;bk=%d;r2=%d", g_gdi.GetMapMode(dc), g_gdi.GetBkMode(dc), g_gdi.GetROP2(dc));
        emit4("dc.restore.abs_1", 0, 0, ret_s, aux_s, "mut=0");

        const struct { const char *name; HDC t; int lvl; } rbad[] = {
            { "lvl0",    dc,      0   },
            { "lvl99",   dc,      99  },
            { "lvl_n99", dc,     -99  },
            { "null_dc", NULL,   -1   },
            { "bad_dc",  hbad_dc,-1   }
        };
        for (size_t i = 0; i < sizeof(rbad) / sizeof(rbad[0]); i++) {
            BOOL ok = FALSE;
            snprintf(key, sizeof(key), "dc.restore.err.%s", rbad[i].name);
            SW_TRY_BEGIN();
                ok = g_gdi.RestoreDC(rbad[i].t, rbad[i].lvl);
            SW_TRY_END();
            snprintf(ret_s, sizeof(ret_s), "ok=%d", ok != 0);
            emit4(key, _exc, _exc_code, ret_s, "-", "mut=0");
            SW_TRY_DONE();
        }
        snprintf(ret_s, sizeof(ret_s), "r=%d/%d", g_gdi.SaveDC(NULL), g_gdi.SaveDC(hbad_dc));
        emit4("dc.save.invalid", 0, 0, ret_s, "-", "mut=0");
    }

    /* Mode setter tables */
    if (dc && g_gdi.SetMapMode && g_gdi.GetMapMode) {
        static const int mms[] = { 1, 2, 3, 4, 5, 6, 7, 8, 0, 9, 99 };
        for (size_t i = 0; i < sizeof(mms) / sizeof(mms[0]); i++) {
            int prev = g_gdi.SetMapMode(dc, mms[i]);
            int cur  = g_gdi.GetMapMode(dc);
            snprintf(key, sizeof(key), "dc.mapmode.%d", mms[i]);
            snprintf(ret_s, sizeof(ret_s), "prev=%d", prev);
            snprintf(aux_s, sizeof(aux_s), "cur=%d", cur);
            emit4(key, 0, 0, ret_s, aux_s, "mut=0");
        }
        g_gdi.SetMapMode(dc, MM_TEXT);
        snprintf(ret_s, sizeof(ret_s), "prev=%d", g_gdi.SetMapMode(hbad_dc, MM_TEXT));
        emit4("dc.mapmode.bad_dc", 0, 0, ret_s, "-", "mut=0");
    }
    if (dc && g_gdi.SetBkMode && g_gdi.GetBkMode) {
        static const int bks[] = { 1, 2, 0, 3, 99 };
        for (size_t i = 0; i < sizeof(bks) / sizeof(bks[0]); i++) {
            int prev = g_gdi.SetBkMode(dc, bks[i]);
            int cur  = g_gdi.GetBkMode(dc);
            snprintf(key, sizeof(key), "dc.bkmode.%d", bks[i]);
            snprintf(ret_s, sizeof(ret_s), "prev=%d", prev);
            snprintf(aux_s, sizeof(aux_s), "cur=%d", cur);
            emit4(key, 0, 0, ret_s, aux_s, "mut=0");
        }
        g_gdi.SetBkMode(dc, OPAQUE);
    }
    if (dc && g_gdi.SetROP2 && g_gdi.GetROP2) {
        static const int r2s[] = { 1, 13, 16, 0, 17, 99 };
        for (size_t i = 0; i < sizeof(r2s) / sizeof(r2s[0]); i++) {
            int prev = g_gdi.SetROP2(dc, r2s[i]);
            int cur  = g_gdi.GetROP2(dc);
            snprintf(key, sizeof(key), "dc.rop2.%d", r2s[i]);
            snprintf(ret_s, sizeof(ret_s), "prev=%d", prev);
            snprintf(aux_s, sizeof(aux_s), "cur=%d", cur);
            emit4(key, 0, 0, ret_s, aux_s, "mut=0");
        }
        g_gdi.SetROP2(dc, R2_COPYPEN);
    }
    if (dc && g_gdi.SetStretchBltMode && g_gdi.GetStretchBltMode) {
        static const int sbs[] = { 1, 2, 3, 4, 0, 5, 99 };
        for (size_t i = 0; i < sizeof(sbs) / sizeof(sbs[0]); i++) {
            int prev = g_gdi.SetStretchBltMode(dc, sbs[i]);
            int cur  = g_gdi.GetStretchBltMode(dc);
            snprintf(key, sizeof(key), "dc.stretchmode.%d", sbs[i]);
            snprintf(ret_s, sizeof(ret_s), "prev=%d", prev);
            snprintf(aux_s, sizeof(aux_s), "cur=%d", cur);
            emit4(key, 0, 0, ret_s, aux_s, "mut=0");
        }
        g_gdi.SetStretchBltMode(dc, COLORONCOLOR);
    }
    if (dc && g_gdi.SelectClipRgn && g_gdi.GetClipBox && g_gdi.CreateRectRgn && g_gdi.CombineRgn) {
        HRGN rs = g_gdi.CreateRectRgn(4, 6, 20, 24);
        HRGN ra = g_gdi.CreateRectRgn(2, 2, 10, 10);
        HRGN rb = g_gdi.CreateRectRgn(16, 16, 28, 28);
        HRGN rc = g_gdi.CreateRectRgn(0, 0, 0, 0);
        g_gdi.CombineRgn(rc, ra, rb, RGN_OR);
        const struct { const char *name; HDC t; HRGN r; int do_sel; } clips[] = {
            { "default", dc,      NULL,               0 },
            { "simple",  dc,      rs,                 1 },
            { "complex", dc,      rc,                 1 },
            { "clear",   dc,      NULL,               1 },
            { "bad_rgn", dc,      (HRGN)SW_BAD_HANDLE,1 },
            { "bad_dc",  hbad_dc, rs,                 1 }
        };
        for (size_t i = 0; i < sizeof(clips) / sizeof(clips[0]); i++) {
            int sr = 0, cb = 0;
            RECT bx = {0,0,0,0};
            snprintf(key, sizeof(key), "dc.clip.%s", clips[i].name);
            SW_TRY_BEGIN();
                sr = clips[i].do_sel ? g_gdi.SelectClipRgn(clips[i].t, clips[i].r) : 0;
                cb = g_gdi.GetClipBox(clips[i].t, &bx);
            SW_TRY_END();
            snprintf(ret_s, sizeof(ret_s), "sr=%d;cb=%d", sr, cb);
            snprintf(mut_s, sizeof(mut_s), "box=%ld,%ld,%ld,%ld", (long)bx.left, (long)bx.top, (long)bx.right, (long)bx.bottom);
            emit4(key, _exc, _exc_code, ret_s, "-", mut_s);
            SW_TRY_DONE();
        }
        g_gdi.DeleteObject(rs); g_gdi.DeleteObject(ra); g_gdi.DeleteObject(rb); g_gdi.DeleteObject(rc);
    }

    if (dc && dc_old) g_gdi.SelectObject(dc, dc_old);
    if (dc_bmp) g_gdi.DeleteObject(dc_bmp);
    if (dc) g_gdi.DeleteDC(dc);

    /* 5b. CreateDIBSection matrix */
    if (g_gdi.CreateDIBSection && g_gdi.GetObjectW) {
        static const struct {
            const char *name; DWORD bisz; LONG w, h; WORD bpp; DWORD comp; UINT usage; int null_bmi; int null_ppv;
        } dcases[] = {
            { "1bpp_bu",      40, 8,  8,  1, BI_RGB,       DIB_RGB_COLORS, 0, 0 },
            { "1bpp_td",      40, 8, -8,  1, BI_RGB,       DIB_RGB_COLORS, 0, 0 },
            { "4bpp_bu",      40, 8,  8,  4, BI_RGB,       DIB_RGB_COLORS, 0, 0 },
            { "4bpp_td",      40, 8, -8,  4, BI_RGB,       DIB_RGB_COLORS, 0, 0 },
            { "8bpp_bu",      40, 8,  8,  8, BI_RGB,       DIB_RGB_COLORS, 0, 0 },
            { "8bpp_td",      40, 8, -8,  8, BI_RGB,       DIB_RGB_COLORS, 0, 0 },
            { "16bpp_bu",     40, 8,  8, 16, BI_RGB,       DIB_RGB_COLORS, 0, 0 },
            { "16bpp_td",     40, 8, -8, 16, BI_RGB,       DIB_RGB_COLORS, 0, 0 },
            { "24bpp_bu",     40, 8,  8, 24, BI_RGB,       DIB_RGB_COLORS, 0, 0 },
            { "24bpp_td",     40, 8, -8, 24, BI_RGB,       DIB_RGB_COLORS, 0, 0 },
            { "32bpp_bu",     40, 8,  8, 32, BI_RGB,       DIB_RGB_COLORS, 0, 0 },
            { "32bpp_td",     40, 8, -8, 32, BI_RGB,       DIB_RGB_COLORS, 0, 0 },
            { "16bpp_bf565",  40, 8, -8, 16, BI_BITFIELDS, DIB_RGB_COLORS, 0, 0 },
            { "32bpp_bf",     40, 8, -8, 32, BI_BITFIELDS, DIB_RGB_COLORS, 0, 0 },
            { "24bpp_bf_bad", 40, 8, -8, 24, BI_BITFIELDS, DIB_RGB_COLORS, 0, 0 },
            { "8bpp_rle8",    40, 8,  8,  8, BI_RLE8,      DIB_RGB_COLORS, 0, 0 },
            { "w0",           40, 0,  8, 32, BI_RGB,       DIB_RGB_COLORS, 0, 0 },
            { "h0",           40, 8,  0, 32, BI_RGB,       DIB_RGB_COLORS, 0, 0 },
            { "bisz0",         0, 8,  8, 32, BI_RGB,       DIB_RGB_COLORS, 0, 0 },
            { "bisz16",       16, 8,  8, 32, BI_RGB,       DIB_RGB_COLORS, 0, 0 },
            { "bisz999",     999, 8,  8, 32, BI_RGB,       DIB_RGB_COLORS, 0, 0 },
            { "usage99",      40, 8,  8, 32, BI_RGB,       99u,            0, 0 },
            { "null_bmi",     40, 8,  8, 32, BI_RGB,       DIB_RGB_COLORS, 1, 0 },
            { "null_ppv",     40, 8, -8, 32, BI_RGB,       DIB_RGB_COLORS, 0, 1 }
        };
        for (size_t i = 0; i < sizeof(dcases) / sizeof(dcases[0]); i++) {
            SW_BMI256 bmi;
            memset(&bmi, 0, sizeof(bmi));
            bmi.bmiHeader.biSize        = dcases[i].bisz;
            bmi.bmiHeader.biWidth       = dcases[i].w;
            bmi.bmiHeader.biHeight      = dcases[i].h;
            bmi.bmiHeader.biPlanes      = 1;
            bmi.bmiHeader.biBitCount    = dcases[i].bpp;
            bmi.bmiHeader.biCompression = dcases[i].comp;
            if (dcases[i].comp == BI_BITFIELDS) {
                DWORD *masks = (DWORD *)bmi.bmiColors;
                if (dcases[i].bpp == 16) { masks[0] = 0xF800u; masks[1] = 0x07E0u; masks[2] = 0x001Fu; }
                else { masks[0] = 0x00FF0000u; masks[1] = 0x0000FF00u; masks[2] = 0x000000FFu; }
            }
            void *bits = NULL;
            HBITMAP hb = NULL;
            DWORD gle = GLE_SENTINEL;
            snprintf(key, sizeof(key), "dib.create.%s", dcases[i].name);
            SetLastError(GLE_SENTINEL);
            SW_TRY_BEGIN();
                hb = g_gdi.CreateDIBSection(NULL, dcases[i].null_bmi ? NULL : (const BITMAPINFO *)&bmi,
                                            dcases[i].usage, dcases[i].null_ppv ? NULL : &bits, NULL, 0);
                gle = GetLastError();
            SW_TRY_END();
            fmt_gle(gles, sizeof(gles), gle);
            if (hb) {
                BITMAP bm; DIBSECTION ds;
                memset(&bm, 0, sizeof(bm)); memset(&ds, 0, sizeof(ds));
                int bmr = g_gdi.GetObjectW(hb, (int)sizeof(bm), &bm);
                int dsr = g_gdi.GetObjectW(hb, (int)sizeof(ds), &ds);
                snprintf(ret_s, sizeof(ret_s), "ok=1;bm=%d;ds=%d", bmr, dsr);
                snprintf(aux_s, sizeof(aux_s), "gle=%s", gles);
                snprintf(mut_s, sizeof(mut_s), "wb=%ld;bpp=%u;bits=%d",
                         (long)bm.bmWidthBytes, (unsigned)bm.bmBitsPixel, bm.bmBits != NULL);
                g_gdi.DeleteObject(hb);
            } else {
                snprintf(ret_s, sizeof(ret_s), "ok=0");
                snprintf(aux_s, sizeof(aux_s), "gle=%s", gles);
                snprintf(mut_s, sizeof(mut_s), "bits=%d", bits != NULL);
            }
            emit4(key, _exc, _exc_code, ret_s, aux_s, mut_s);
            SW_TRY_DONE();
        }
    }

    /* 5c. SetPixel / GetPixel + 5d. BitBlt + 5e. StretchBlt */
    {
        HDC src_dc = g_gdi.CreateCompatibleDC(NULL);
        HDC dst_dc = g_gdi.CreateCompatibleDC(NULL);
        uint32_t *sb = NULL, *db = NULL;
        HBITMAP sh = make_dib32(8, 8, &sb);
        HBITMAP dh = make_dib32(8, 8, &db);
        HGDIOBJ so = (src_dc && sh) ? g_gdi.SelectObject(src_dc, sh) : NULL;
        HGDIOBJ do_ = (dst_dc && dh) ? g_gdi.SelectObject(dst_dc, dh) : NULL;
        HBRUSH pbr = g_gdi.CreateSolidBrush ? g_gdi.CreateSolidBrush(RGB(0x30, 0x60, 0x70)) : NULL;
        HGDIOBJ obr = (dst_dc && pbr) ? g_gdi.SelectObject(dst_dc, pbr) : NULL;

        if (dst_dc && db && g_gdi.SetPixel && g_gdi.GetPixel) {
            COLORREF sr = g_gdi.SetPixel(dst_dc, 2, 3, RGB(0x12, 0x34, 0x56));
            COLORREF gr = g_gdi.GetPixel(dst_dc, 2, 3);
            snprintf(ret_s, sizeof(ret_s), "set=0x%06lx", (unsigned long)sr);
            snprintf(aux_s, sizeof(aux_s), "get=0x%06lx", (unsigned long)gr);
            snprintf(mut_s, sizeof(mut_s), "raw=0x%08lx", (unsigned long)(db[3 * 8 + 2] & 0x00FFFFFFu));
            emit4("px.set_get_2_3", 0, 0, ret_s, aux_s, mut_s);

            const struct { const char *name; HDC t; int x, y; } oob[] = {
                { "neg",    dst_dc, -1, 0 },
                { "x8",     dst_dc,  8, 0 },
                { "y8",     dst_dc,  0, 8 },
                { "bad_dc", hbad_dc, 0, 0 }
            };
            for (size_t i = 0; i < sizeof(oob) / sizeof(oob[0]); i++) {
                COLORREF sp = g_gdi.SetPixel(oob[i].t, oob[i].x, oob[i].y, RGB(1, 2, 3));
                COLORREF gp = g_gdi.GetPixel(oob[i].t, oob[i].x, oob[i].y);
                snprintf(key, sizeof(key), "px.err.%s", oob[i].name);
                snprintf(ret_s, sizeof(ret_s), "s=0x%08lx", (unsigned long)sp);
                snprintf(aux_s, sizeof(aux_s), "g=0x%08lx", (unsigned long)gp);
                emit4(key, 0, 0, ret_s, aux_s, "mut=0");
            }
        }

        if (src_dc && dst_dc && sb && db && g_gdi.BitBlt && g_gdi.GetPixel) {
            static const struct { const char *name; DWORD rop; } rops[] = {
                { "SRCCOPY",    SRCCOPY    },
                { "BLACKNESS",  BLACKNESS  },
                { "WHITENESS",  WHITENESS  },
                { "PATCOPY",    PATCOPY    },
                { "DSTINVERT",  DSTINVERT  },
                { "SRCINVERT",  SRCINVERT  },
                { "SRCPAINT",   SRCPAINT   },
                { "SRCAND",     SRCAND     },
                { "NOTSRCCOPY", NOTSRCCOPY },
                { "MERGECOPY",  MERGECOPY  }
            };
            for (size_t i = 0; i < sizeof(rops) / sizeof(rops[0]); i++) {
                fill_u32(sb, 64, 0x00A05030u); /* R=A0 G=50 B=30 */
                fill_u32(db, 64, 0x0060C090u); /* R=60 G=C0 B=90 */
                BOOL ok = FALSE; DWORD gle = GLE_SENTINEL;
                snprintf(key, sizeof(key), "blt.bit.%s", rops[i].name);
                SetLastError(GLE_SENTINEL);
                SW_TRY_BEGIN();
                    ok = g_gdi.BitBlt(dst_dc, 0, 0, 8, 8, src_dc, 0, 0, rops[i].rop);
                    gle = GetLastError();
                SW_TRY_END();
                fmt_gle(gles, sizeof(gles), gle);
                COLORREF px = g_gdi.GetPixel(dst_dc, 2, 2);
                snprintf(ret_s, sizeof(ret_s), "ok=%d", ok != 0);
                snprintf(aux_s, sizeof(aux_s), "gle=%s", gles);
                snprintf(mut_s, sizeof(mut_s), "px=0x%06lx", (unsigned long)px);
                emit4(key, _exc, _exc_code, ret_s, aux_s, mut_s);
                SW_TRY_DONE();
            }
            /* Edge & error BitBlt */
            const struct { const char *name; HDC d, s; int dx, dy, w, h, sx, sy; } bedges[] = {
                { "oob_neg_src", dst_dc,  src_dc,  0, 0, 4, 4, -2, -2 },
                { "oob_past",    dst_dc,  src_dc,  0, 0, 4, 4,  6,  6 },
                { "bad_dst",     hbad_dc, src_dc,  0, 0, 4, 4,  0,  0 },
                { "bad_src",     dst_dc,  hbad_dc, 0, 0, 4, 4,  0,  0 }
            };
            for (size_t i = 0; i < sizeof(bedges) / sizeof(bedges[0]); i++) {
                BOOL ok = FALSE; DWORD gle = GLE_SENTINEL;
                snprintf(key, sizeof(key), "blt.bit.edge.%s", bedges[i].name);
                SetLastError(GLE_SENTINEL);
                SW_TRY_BEGIN();
                    ok = g_gdi.BitBlt(bedges[i].d, bedges[i].dx, bedges[i].dy, bedges[i].w, bedges[i].h,
                                      bedges[i].s, bedges[i].sx, bedges[i].sy, SRCCOPY);
                    gle = GetLastError();
                SW_TRY_END();
                fmt_gle(gles, sizeof(gles), gle);
                snprintf(ret_s, sizeof(ret_s), "ok=%d", ok != 0);
                snprintf(aux_s, sizeof(aux_s), "gle=%s", gles);
                emit4(key, _exc, _exc_code, ret_s, aux_s, "mut=0");
                SW_TRY_DONE();
            }
        }

        if (src_dc && dst_dc && sb && db && g_gdi.StretchBlt && g_gdi.GetPixel) {
            if (g_gdi.SetStretchBltMode) g_gdi.SetStretchBltMode(dst_dc, COLORONCOLOR);
            fill_u32(sb, 64, 0);
            sb[0 * 8 + 0] = 0x00FF0000u; /* TL red */
            sb[0 * 8 + 1] = 0x0000FF00u; /* TR green */
            sb[1 * 8 + 0] = 0x000000FFu; /* BL blue */
            sb[1 * 8 + 1] = 0x00FFFF00u; /* BR yellow */

            fill_u32(db, 64, 0);
            BOOL ok = g_gdi.StretchBlt(dst_dc, 0, 0, 4, 4, src_dc, 0, 0, 2, 2, SRCCOPY);
            snprintf(ret_s, sizeof(ret_s), "ok=%d", ok != 0);
            snprintf(aux_s, sizeof(aux_s), "tl=0x%06lx;tr=0x%06lx",
                     (unsigned long)g_gdi.GetPixel(dst_dc, 0, 0),
                     (unsigned long)g_gdi.GetPixel(dst_dc, 3, 0));
            snprintf(mut_s, sizeof(mut_s), "bl=0x%06lx;br=0x%06lx",
                     (unsigned long)g_gdi.GetPixel(dst_dc, 0, 3),
                     (unsigned long)g_gdi.GetPixel(dst_dc, 3, 3));
            emit4("blt.stretch.up_2x", 0, 0, ret_s, aux_s, mut_s);

            fill_u32(db, 64, 0);
            ok = g_gdi.StretchBlt(dst_dc, 3, 0, -4, 4, src_dc, 0, 0, 2, 2, SRCCOPY);
            snprintf(ret_s, sizeof(ret_s), "ok=%d", ok != 0);
            snprintf(aux_s, sizeof(aux_s), "p0=0x%06lx;p2=0x%06lx",
                     (unsigned long)g_gdi.GetPixel(dst_dc, 0, 0),
                     (unsigned long)g_gdi.GetPixel(dst_dc, 2, 0));
            snprintf(mut_s, sizeof(mut_s), "p3=0x%06lx",
                     (unsigned long)g_gdi.GetPixel(dst_dc, 3, 0));
            emit4("blt.stretch.flip_h", 0, 0, ret_s, aux_s, mut_s);

            ok = g_gdi.StretchBlt(hbad_dc, 0, 0, 4, 4, src_dc, 0, 0, 2, 2, SRCCOPY);
            snprintf(ret_s, sizeof(ret_s), "ok=%d", ok != 0);
            emit4("blt.stretch.bad_dc", 0, 0, ret_s, "-", "mut=0");
        }

        if (dst_dc && obr) g_gdi.SelectObject(dst_dc, obr);
        if (pbr) g_gdi.DeleteObject(pbr);
        if (dst_dc && do_) g_gdi.SelectObject(dst_dc, do_);
        if (src_dc && so) g_gdi.SelectObject(src_dc, so);
        if (dh) g_gdi.DeleteObject(dh);
        if (sh) g_gdi.DeleteObject(sh);
        if (dst_dc) g_gdi.DeleteDC(dst_dc);
        if (src_dc) g_gdi.DeleteDC(src_dc);
    }

    /* 5f. AlphaBlend on 4x4 32-bpp DIBs (premultiplied alpha math) */
    if (g_gdi.AlphaBlend) {
        HDC sdc = g_gdi.CreateCompatibleDC(NULL);
        HDC ddc = g_gdi.CreateCompatibleDC(NULL);
        uint32_t *sb = NULL, *db = NULL;
        HBITMAP sh = make_dib32(4, 4, &sb);
        HBITMAP dh = make_dib32(4, 4, &db);
        HGDIOBJ so = (sdc && sh) ? g_gdi.SelectObject(sdc, sh) : NULL;
        HGDIOBJ do_ = (ddc && dh) ? g_gdi.SelectObject(ddc, dh) : NULL;
        if (sdc && ddc && sb && db) {
            static const struct {
                const char *name; uint32_t src_px, dst_px; BYTE op, sca, fmt; int w; int bad_dc;
            } acases[] = {
                { "opaque_255",   0xFF502814u, 0xFFC89664u, AC_SRC_OVER, 255, 0,            4, 0 },
                { "const_128",    0xFF502814u, 0xFFC89664u, AC_SRC_OVER, 128, 0,            4, 0 },
                { "const_0",      0xFF502814u, 0xFFC89664u, AC_SRC_OVER,   0, 0,            4, 0 },
                { "perpx_255",    0x80402010u, 0xFF64C832u, AC_SRC_OVER, 255, AC_SRC_ALPHA, 4, 0 },
                { "perpx_128",    0x80402010u, 0xFF64C832u, AC_SRC_OVER, 128, AC_SRC_ALPHA, 4, 0 },
                { "perpx_a0",     0x00000000u, 0xC864788Cu, AC_SRC_OVER, 255, AC_SRC_ALPHA, 4, 0 },
                { "bad_op",       0xFF502814u, 0xFFC89664u, 1,           255, 0,            4, 0 },
                { "neg_w",        0xFF502814u, 0xFFC89664u, AC_SRC_OVER, 255, 0,           -4, 0 },
                { "bad_dc",       0xFF502814u, 0xFFC89664u, AC_SRC_OVER, 255, 0,            4, 1 }
            };
            for (size_t i = 0; i < sizeof(acases) / sizeof(acases[0]); i++) {
                fill_u32(sb, 16, acases[i].src_px);
                fill_u32(db, 16, acases[i].dst_px);
                BLENDFUNCTION bf;
                bf.BlendOp = acases[i].op;
                bf.BlendFlags = 0;
                bf.SourceConstantAlpha = acases[i].sca;
                bf.AlphaFormat = acases[i].fmt;
                BOOL ok = FALSE; DWORD gle = GLE_SENTINEL;
                snprintf(key, sizeof(key), "blt.alpha.%s", acases[i].name);
                SetLastError(GLE_SENTINEL);
                SW_TRY_BEGIN();
                    ok = g_gdi.AlphaBlend(acases[i].bad_dc ? hbad_dc : ddc, 0, 0, acases[i].w, 4,
                                          sdc, 0, 0, 4, 4, bf);
                    gle = GetLastError();
                SW_TRY_END();
                fmt_gle(gles, sizeof(gles), gle);
                snprintf(ret_s, sizeof(ret_s), "ok=%d", ok != 0);
                snprintf(aux_s, sizeof(aux_s), "gle=%s", gles);
                snprintf(mut_s, sizeof(mut_s), "px=0x%08lx", (unsigned long)db[0]);
                emit4(key, _exc, _exc_code, ret_s, aux_s, mut_s);
                SW_TRY_DONE();
            }
        }
        if (ddc && do_) g_gdi.SelectObject(ddc, do_);
        if (sdc && so) g_gdi.SelectObject(sdc, so);
        if (dh) g_gdi.DeleteObject(dh);
        if (sh) g_gdi.DeleteObject(sh);
        if (ddc) g_gdi.DeleteDC(ddc);
        if (sdc) g_gdi.DeleteDC(sdc);
    }

    /* 5g. GetDIBits (header query, 32-bpp td/bu, 24-bpp, cScanLines=0, bad biSize/DC/HBITMAP) */
    if (g_gdi.GetDIBits) {
        HDC gdc = g_gdi.CreateCompatibleDC(NULL);
        uint32_t *bits = NULL;
        HBITMAP hb = make_dib32(4, 4, &bits);
        if (gdc && hb && bits) {
            for (int x = 0; x < 4; x++) {
                bits[0 * 4 + x] = 0x00112233u; /* row 0 (top): R=11 G=22 B=33 */
                bits[3 * 4 + x] = 0x00AABBCCu; /* row 3 (bot): R=AA G=BB B=CC */
            }
            /* Note: hb is NOT selected into gdc per MSDN GetDIBits requirement. */
            SW_BMI256 bmi;
            unsigned char out[128];
            int r; DWORD gle;

            /* Header query (lpvBits=NULL, biBitCount=0) */
            memset(&bmi, 0, sizeof(bmi));
            bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
            r = 0; gle = GLE_SENTINEL;
            SetLastError(GLE_SENTINEL);
            SW_TRY_BEGIN();
                r = g_gdi.GetDIBits(gdc, hb, 0, 4, NULL, (LPBITMAPINFO)&bmi, DIB_RGB_COLORS);
                gle = GetLastError();
            SW_TRY_END();
            fmt_gle(gles, sizeof(gles), gle);
            snprintf(ret_s, sizeof(ret_s), "ret=%d", r);
            snprintf(aux_s, sizeof(aux_s), "w=%ld;h=%ld;bpp=%u",
                     (long)bmi.bmiHeader.biWidth, (long)bmi.bmiHeader.biHeight, (unsigned)bmi.bmiHeader.biBitCount);
            snprintf(mut_s, sizeof(mut_s), "comp=%lu;img=%lu",
                     (unsigned long)bmi.bmiHeader.biCompression, (unsigned long)bmi.bmiHeader.biSizeImage);
            emit4("dibits.hdr_query", _exc, _exc_code, ret_s, aux_s, mut_s);
            SW_TRY_DONE();

            /* 32-bpp top-down & bottom-up readback */
            static const struct { const char *name; LONG h; } r32[2] = {
                { "read32_td", -4 }, { "read32_bu", 4 }
            };
            for (int i = 0; i < 2; i++) {
                memset(&bmi, 0, sizeof(bmi));
                bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
                bmi.bmiHeader.biWidth = 4;
                bmi.bmiHeader.biHeight = r32[i].h;
                bmi.bmiHeader.biPlanes = 1;
                bmi.bmiHeader.biBitCount = 32;
                bmi.bmiHeader.biCompression = BI_RGB;
                memset(out, FILL_BYTE, sizeof(out));
                r = 0; gle = GLE_SENTINEL;
                snprintf(key, sizeof(key), "dibits.%s", r32[i].name);
                SetLastError(GLE_SENTINEL);
                SW_TRY_BEGIN();
                    r = g_gdi.GetDIBits(gdc, hb, 0, 4, out, (LPBITMAPINFO)&bmi, DIB_RGB_COLORS);
                    gle = GetLastError();
                SW_TRY_END();
                uint32_t p0 = 0, p3 = 0;
                memcpy(&p0, out, 4);
                memcpy(&p3, out + 3 * 16, 4);
                snprintf(ret_s, sizeof(ret_s), "ret=%d", r);
                snprintf(aux_s, sizeof(aux_s), "p0=0x%06lx", (unsigned long)(p0 & 0x00FFFFFFu));
                snprintf(mut_s, sizeof(mut_s), "p3=0x%06lx", (unsigned long)(p3 & 0x00FFFFFFu));
                emit4(key, _exc, _exc_code, ret_s, aux_s, mut_s);
                SW_TRY_DONE();
            }

            /* 24-bpp top-down readback (4px * 3B = 12B stride, already 4B aligned) */
            memset(&bmi, 0, sizeof(bmi));
            bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
            bmi.bmiHeader.biWidth = 4;
            bmi.bmiHeader.biHeight = -4;
            bmi.bmiHeader.biPlanes = 1;
            bmi.bmiHeader.biBitCount = 24;
            bmi.bmiHeader.biCompression = BI_RGB;
            memset(out, FILL_BYTE, sizeof(out));
            r = 0;
            SW_TRY_BEGIN();
                r = g_gdi.GetDIBits(gdc, hb, 0, 4, out, (LPBITMAPINFO)&bmi, DIB_RGB_COLORS);
            SW_TRY_END();
            snprintf(ret_s, sizeof(ret_s), "ret=%d", r);
            snprintf(aux_s, sizeof(aux_s), "r0=%02x%02x%02x", out[0], out[1], out[2]);
            snprintf(mut_s, sizeof(mut_s), "r3=%02x%02x%02x", out[36], out[37], out[38]);
            emit4("dibits.read24_td", _exc, _exc_code, ret_s, aux_s, mut_s);
            SW_TRY_DONE();

            /* Edge / error cases */
            const struct { const char *name; HDC d; HBITMAP b; UINT cscan; DWORD bisz; } ecases[] = {
                { "cscan0",     gdc,     hb,                   0u, 40u },
                { "bad_bisz0",  gdc,     hb,                   4u,  0u },
                { "bad_dc",     hbad_dc, hb,                   4u, 40u },
                { "bad_bmp",    gdc,     (HBITMAP)SW_BAD_HANDLE,4u, 40u }
            };
            for (size_t i = 0; i < sizeof(ecases) / sizeof(ecases[0]); i++) {
                memset(&bmi, 0, sizeof(bmi));
                bmi.bmiHeader.biSize = ecases[i].bisz;
                bmi.bmiHeader.biWidth = 4;
                bmi.bmiHeader.biHeight = -4;
                bmi.bmiHeader.biPlanes = 1;
                bmi.bmiHeader.biBitCount = 32;
                bmi.bmiHeader.biCompression = BI_RGB;
                memset(out, FILL_BYTE, sizeof(out));
                r = 0; gle = GLE_SENTINEL;
                snprintf(key, sizeof(key), "dibits.err.%s", ecases[i].name);
                SetLastError(GLE_SENTINEL);
                SW_TRY_BEGIN();
                    r = g_gdi.GetDIBits(ecases[i].d, ecases[i].b, 0, ecases[i].cscan, out, (LPBITMAPINFO)&bmi, DIB_RGB_COLORS);
                    gle = GetLastError();
                SW_TRY_END();
                fmt_gle(gles, sizeof(gles), gle);
                snprintf(ret_s, sizeof(ret_s), "ret=%d", r);
                snprintf(aux_s, sizeof(aux_s), "gle=%s", gles);
                snprintf(mut_s, sizeof(mut_s), "mut=%d", buf_mutated(out, 64, FILL_BYTE));
                emit4(key, _exc, _exc_code, ret_s, aux_s, mut_s);
                SW_TRY_DONE();
            }
        }
        if (hb) g_gdi.DeleteObject(hb);
        if (gdc) g_gdi.DeleteDC(gdc);
    }
}

/* =========================================================================
 * Section 6: GetObjectW / GetObjectType / SelectObject / DeleteObject / Stock
 * ========================================================================= */
static void probe_sec6_gdi_objects(void)
{
    if (!g_gdi.GetObjectType || !g_gdi.GetObjectW || !g_gdi.SelectObject ||
        !g_gdi.DeleteObject || !g_gdi.CreateCompatibleDC || !g_gdi.DeleteDC) return;

    char key[96], ret_s[64], aux_s[128], mut_s[128], gles[32];
    unsigned char buf[256];

    HDC test_dc = g_gdi.CreateCompatibleDC(NULL);
    HDC ref_dc  = g_gdi.CreateCompatibleDC(NULL);
    HBITMAP ref_dib = make_dib32(8, 8, NULL);
    HGDIOBJ ref_old = (ref_dc && ref_dib) ? g_gdi.SelectObject(ref_dc, ref_dib) : NULL;

    LOGBRUSH lb;
    lb.lbStyle = BS_SOLID;
    lb.lbColor = RGB(0xAA, 0xBB, 0xCC);
    lb.lbHatch = 0;

    LOGFONTW lf;
    memset(&lf, 0, sizeof(lf));
    lf.lfHeight = -16;
    lf.lfWeight = 400;
    lf.lfCharSet = ANSI_CHARSET;
    memcpy(lf.lfFaceName, L"Sweep9Font", sizeof(L"Sweep9Font"));

    SW_LOGPAL4 lp;
    memset(&lp, 0, sizeof(lp));
    lp.palVersion = 0x0300;
    lp.palNumEntries = 4;
    lp.palPalEntry[0].peRed = 255;
    lp.palPalEntry[1].peGreen = 255;
    lp.palPalEntry[2].peBlue = 255;

    typedef struct {
        const char *name;
        HGDIOBJ h;
        int is_dc;
    } GdiObjCase;

    GdiObjCase objs[13];
    objs[0].name  = "pen_solid";   objs[0].h  = g_gdi.CreatePen ? g_gdi.CreatePen(PS_SOLID, 2, RGB(0x11,0x22,0x33)) : NULL;               objs[0].is_dc  = 0;
    objs[1].name  = "pen_ext";     objs[1].h  = g_gdi.ExtCreatePen ? g_gdi.ExtCreatePen(PS_GEOMETRIC|PS_SOLID, 3, &lb, 0, NULL) : NULL;    objs[1].is_dc  = 0;
    objs[2].name  = "brush_solid"; objs[2].h  = g_gdi.CreateSolidBrush ? g_gdi.CreateSolidBrush(RGB(0x44,0x55,0x66)) : NULL;               objs[2].is_dc  = 0;
    objs[3].name  = "brush_hatch"; objs[3].h  = g_gdi.CreateHatchBrush ? g_gdi.CreateHatchBrush(HS_CROSS, RGB(0x77,0x88,0x99)) : NULL;     objs[3].is_dc  = 0;
    objs[4].name  = "bmp_ddb";     objs[4].h  = g_gdi.CreateBitmap ? g_gdi.CreateBitmap(16, 8, 1, 32, NULL) : NULL;                        objs[4].is_dc  = 0;
    objs[5].name  = "bmp_compat";  objs[5].h  = (g_gdi.CreateCompatibleBitmap && ref_dc) ? g_gdi.CreateCompatibleBitmap(ref_dc, 12, 6) : NULL; objs[5].is_dc = 0;
    objs[6].name  = "bmp_dib";     objs[6].h  = make_dib32(16, 8, NULL);                                                                   objs[6].is_dc  = 0;
    objs[7].name  = "font";        objs[7].h  = g_gdi.CreateFontIndirectW ? g_gdi.CreateFontIndirectW(&lf) : NULL;                         objs[7].is_dc  = 0;
    objs[8].name  = "palette";     objs[8].h  = g_gdi.CreatePalette ? g_gdi.CreatePalette((const LOGPALETTE *)&lp) : NULL;                 objs[8].is_dc  = 0;
    objs[9].name  = "rgn";         objs[9].h  = g_gdi.CreateRectRgn ? g_gdi.CreateRectRgn(0, 0, 10, 10) : NULL;                            objs[9].is_dc  = 0;
    objs[10].name = "memdc";       objs[10].h = g_gdi.CreateCompatibleDC(NULL);                                                            objs[10].is_dc = 1;
    objs[11].name = "null";        objs[11].h = NULL;                                                                                      objs[11].is_dc = 0;
    objs[12].name = "bad";         objs[12].h = (HGDIOBJ)SW_BAD_HANDLE;                                                                    objs[12].is_dc = 0;

    for (size_t i = 0; i < sizeof(objs) / sizeof(objs[0]); i++) {
        HGDIOBJ h = objs[i].h;
        DWORD gle, ty;
        int r0, r4, r256;

        /* GetObjectType */
        ty = 0; gle = GLE_SENTINEL;
        snprintf(key, sizeof(key), "gdiobj.%s.type", objs[i].name);
        SetLastError(GLE_SENTINEL);
        SW_TRY_BEGIN();
            ty = g_gdi.GetObjectType(h);
            gle = GetLastError();
        SW_TRY_END();
        fmt_gle(gles, sizeof(gles), gle);
        snprintf(ret_s, sizeof(ret_s), "type=%lu", (unsigned long)ty);
        snprintf(aux_s, sizeof(aux_s), "gle=%s", gles);
        emit4(key, _exc, _exc_code, ret_s, aux_s, "mut=0");
        SW_TRY_DONE();

        /* GetObjectW(h, 0, NULL) */
        r0 = 0; gle = GLE_SENTINEL;
        snprintf(key, sizeof(key), "gdiobj.%s.get0", objs[i].name);
        SetLastError(GLE_SENTINEL);
        SW_TRY_BEGIN();
            r0 = g_gdi.GetObjectW(h, 0, NULL);
            gle = GetLastError();
        SW_TRY_END();
        fmt_gle(gles, sizeof(gles), gle);
        snprintf(ret_s, sizeof(ret_s), "ret=%d", r0);
        snprintf(aux_s, sizeof(aux_s), "gle=%s", gles);
        emit4(key, _exc, _exc_code, ret_s, aux_s, "mut=0");
        SW_TRY_DONE();

        /* GetObjectW(h, 4, buf4) */
        memset(buf, FILL_BYTE, sizeof(buf));
        r4 = 0; gle = GLE_SENTINEL;
        snprintf(key, sizeof(key), "gdiobj.%s.get4", objs[i].name);
        SetLastError(GLE_SENTINEL);
        SW_TRY_BEGIN();
            r4 = g_gdi.GetObjectW(h, 4, buf);
            gle = GetLastError();
        SW_TRY_END();
        fmt_gle(gles, sizeof(gles), gle);
        snprintf(ret_s, sizeof(ret_s), "ret=%d", r4);
        snprintf(aux_s, sizeof(aux_s), "gle=%s", gles);
        snprintf(mut_s, sizeof(mut_s), "mut=%d", buf_mutated(buf, 4, FILL_BYTE));
        emit4(key, _exc, _exc_code, ret_s, aux_s, mut_s);
        SW_TRY_DONE();

        /* GetObjectW(h, 256, buf256) */
        memset(buf, FILL_BYTE, sizeof(buf));
        r256 = 0; gle = GLE_SENTINEL;
        snprintf(key, sizeof(key), "gdiobj.%s.get256", objs[i].name);
        SetLastError(GLE_SENTINEL);
        SW_TRY_BEGIN();
            r256 = g_gdi.GetObjectW(h, 256, buf);
            gle = GetLastError();
        SW_TRY_END();
        fmt_gle(gles, sizeof(gles), gle);
        snprintf(ret_s, sizeof(ret_s), "ret=%d", r256);
        snprintf(aux_s, sizeof(aux_s), "gle=%s", gles);
        snprintf(mut_s, sizeof(mut_s), "mut=%d", buf_mutated(buf, 256, FILL_BYTE));
        emit4(key, _exc, _exc_code, ret_s, aux_s, mut_s);
        SW_TRY_DONE();

        /* SelectObject(test_dc, h) — classify without emitting raw pointer */
        if (test_dc) {
            HGDIOBJ prev = NULL;
            gle = GLE_SENTINEL;
            snprintf(key, sizeof(key), "gdiobj.%s.select", objs[i].name);
            SetLastError(GLE_SENTINEL);
            SW_TRY_BEGIN();
                prev = g_gdi.SelectObject(test_dc, h);
                gle = GetLastError();
            SW_TRY_END();
            fmt_gle(gles, sizeof(gles), gle);
            if (prev == NULL) {
                snprintf(ret_s, sizeof(ret_s), "null");
            } else if (prev == HGDI_ERROR) {
                snprintf(ret_s, sizeof(ret_s), "hgdi_err");
            } else if (ty == OBJ_REGION) {
                snprintf(ret_s, sizeof(ret_s), "rgn:%lu", (unsigned long)(uintptr_t)prev);
                if (g_gdi.SelectClipRgn) g_gdi.SelectClipRgn(test_dc, NULL);
            } else {
                DWORD pty = g_gdi.GetObjectType(prev);
                snprintf(ret_s, sizeof(ret_s), "prev:%lu", (unsigned long)pty);
                g_gdi.SelectObject(test_dc, prev); /* Restore before DeleteObject */
            }
            snprintf(aux_s, sizeof(aux_s), "gle=%s", gles);
            emit4(key, _exc, _exc_code, ret_s, aux_s, "mut=0");
            SW_TRY_DONE();
        }

        /* DeleteObject(h) */
        {
            BOOL del = FALSE;
            gle = GLE_SENTINEL;
            snprintf(key, sizeof(key), "gdiobj.%s.delete", objs[i].name);
            SetLastError(GLE_SENTINEL);
            SW_TRY_BEGIN();
                del = g_gdi.DeleteObject(h);
                gle = GetLastError();
            SW_TRY_END();
            fmt_gle(gles, sizeof(gles), gle);
            snprintf(ret_s, sizeof(ret_s), "ok=%d", del != 0);
            snprintf(aux_s, sizeof(aux_s), "gle=%s", gles);
            emit4(key, _exc, _exc_code, ret_s, aux_s, "mut=0");
            SW_TRY_DONE();
            if (objs[i].is_dc && h && !del) g_gdi.DeleteDC((HDC)h);
        }
    }

    /* Stock objects: 0..21 + invalid 99 */
    if (g_gdi.GetStockObject) {
        static const int sidx[23] = {
            0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 99
        };
        for (size_t i = 0; i < sizeof(sidx) / sizeof(sidx[0]); i++) {
            HGDIOBJ sh = NULL;
            DWORD ty = 0, gle = GLE_SENTINEL;
            int r0 = 0, r256 = 0;
            BOOL del = FALSE;
            DWORD ty_after = 0;
            snprintf(key, sizeof(key), "gdiobj.stock.%d", sidx[i]);
            SetLastError(GLE_SENTINEL);
            SW_TRY_BEGIN();
                sh = g_gdi.GetStockObject(sidx[i]);
                gle = GetLastError();
                if (sh) {
                    ty = g_gdi.GetObjectType(sh);
                    r0 = g_gdi.GetObjectW(sh, 0, NULL);
                    r256 = g_gdi.GetObjectW(sh, 256, buf);
                    del = g_gdi.DeleteObject(sh);
                    ty_after = g_gdi.GetObjectType(sh);
                }
            SW_TRY_END();
            fmt_gle(gles, sizeof(gles), gle);
            snprintf(ret_s, sizeof(ret_s), "ok=%d;ty=%lu", sh != NULL, (unsigned long)ty);
            snprintf(aux_s, sizeof(aux_s), "sz0=%d;sz256=%d;gle=%s", r0, r256, gles);
            snprintf(mut_s, sizeof(mut_s), "del=%d;after=%lu", del != 0, (unsigned long)ty_after);
            emit4(key, _exc, _exc_code, ret_s, aux_s, mut_s);
            SW_TRY_DONE();
        }
    }

    if (ref_dc && ref_old) g_gdi.SelectObject(ref_dc, ref_old);
    if (ref_dib) g_gdi.DeleteObject(ref_dib);
    if (ref_dc) g_gdi.DeleteDC(ref_dc);
    if (test_dc) g_gdi.DeleteDC(test_dc);
}

int main(void)
{
#ifndef _MSC_VER
    AddVectoredExceptionHandler(1, sweep9_veh);
#endif
    disable_dangerous_privileges();
    load_apis();

    HINSTANCE hinst = GetModuleHandleW(NULL);
    const WCHAR *main_cls = L"TitaniaSweep9Win";
    int reg_ok = 0;
    if (g_u32.RegisterClassExW) {
        WNDCLASSEXW wc;
        memset(&wc, 0, sizeof(wc));
        wc.cbSize = sizeof(wc);
        wc.lpfnWndProc = sweep9_wndproc;
        wc.hInstance = hinst;
        wc.lpszClassName = main_cls;
        reg_ok = (g_u32.RegisterClassExW(&wc) != 0);
    }

    printf("# sweep9_oracle arch=%s ptr=%zu\n", sizeof(void *) == 8 ? "x64" : "x86", sizeof(void *));

    if (reg_ok) {
        probe_sec1_windowing(hinst, main_cls);
        probe_sec2_msg_prop_cls(hinst, main_cls);
    }
    probe_sec3_menus();
    probe_sec4_regions();
    probe_sec5_dc_dib_blt();
    probe_sec6_gdi_objects();

    fflush(stdout);

    if (reg_ok && g_u32.UnregisterClassW) {
        g_u32.UnregisterClassW(main_cls, hinst);
    }
    return 0;
}
