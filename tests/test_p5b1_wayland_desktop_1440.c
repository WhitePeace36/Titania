/*
 * Phase 5 Wave 5B1: Pure-Wayland Desktop Integration (Part 1) dual-arch regression test.
 * Covers:
 *  1. CJK IME (ImmGetContext, ImmSet/GetCompositionStringW, ImmSet/GetCompositionWindow,
 *     ImmSet/GetCandidateWindow, ImmNotifyIME CPS_COMPLETE, probing).
 *  2. Rich Clipboard (CF_UNICODETEXT/CF_TEXT synthesis, CF_DIB/CF_DIBV5 synthesis,
 *     CF_HDROP round-trip, registered "HTML Format", probing, zero self-paste deadlock).
 *  3. Pen / Touch WM_POINTER APIs (dual-arch ABI layouts, EnableMouseInPointer /
 *     IsMouseInPointerEnabled, GetPointerType/Info/InfoHistory/TouchInfo/PenInfo/FrameInfo,
 *     synthetic touch & pen frame delivery, invalid ID & bad-pointer probing).
 *  4. Global Hotkeys (RegisterHotKey/UnregisterHotKey MOD_NOREPEAT, duplicate conflict,
 *     bad flags/HWND, other-thread HWND, DestroyWindow & thread-exit cleanup, zero portal hang).
 *  5. Idle / Sleep Inhibition (SetThreadExecutionState per-thread state transitions,
 *     invalid flags, thread-exit release, PowerCreateRequest/Set/Clear, zero D-Bus hang).
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <imm.h>
#include <shellapi.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <stddef.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

/* ---- Exact Win11 pointer ABI definitions (mingw headers may omit newer structs) ---- */
#ifndef PT_POINTER
#define PT_POINTER  1
#define PT_TOUCH    2
#define PT_PEN      3
#define PT_MOUSE    4
#endif

typedef struct {
    DWORD pointerType;
    UINT32 pointerId;
    UINT32 frameId;
    UINT32 pointerFlags;
    HANDLE sourceDevice;
    HWND hwndTarget;
    POINT ptPixelLocation;
    POINT ptHimetricLocation;
    POINT ptPixelLocationRaw;
    POINT ptHimetricLocationRaw;
    DWORD dwTime;
    UINT32 historyCount;
    INT32 InputData;
    DWORD dwKeyStates;
    UINT64 PerformanceCount;
    DWORD ButtonChangeType;
} TT_POINTER_INFO;

typedef struct {
    TT_POINTER_INFO pointerInfo;
    UINT32 touchFlags;
    UINT32 touchMask;
    RECT rcContact;
    RECT rcContactRaw;
    UINT32 orientation;
    UINT32 pressure;
} TT_POINTER_TOUCH_INFO;

typedef struct {
    TT_POINTER_INFO pointerInfo;
    UINT32 penFlags;
    UINT32 penMask;
    UINT32 pressure;
    UINT32 rotation;
    INT32 tiltX;
    INT32 tiltY;
} TT_POINTER_PEN_INFO;

typedef struct {
    DWORD type;
    union {
        TT_POINTER_TOUCH_INFO touchInfo;
        TT_POINTER_PEN_INFO penInfo;
    };
} TT_POINTER_TYPE_INFO;

typedef HANDLE (WINAPI *pCreateSynthDev_t)(DWORD, ULONG, DWORD);
typedef BOOL (WINAPI *pInjectSynth_t)(HANDLE, const TT_POINTER_TYPE_INFO *, UINT32);
typedef BOOL (WINAPI *pDestroySynthDev_t)(HANDLE);
typedef BOOL (WINAPI *pEnableMIP_t)(BOOL);
typedef BOOL (WINAPI *pIsMIPEnabled_t)(void);
typedef BOOL (WINAPI *pGetPtrType_t)(UINT32, DWORD *);
typedef BOOL (WINAPI *pGetPtrInfo_t)(UINT32, TT_POINTER_INFO *);
typedef BOOL (WINAPI *pGetPtrInfoHist_t)(UINT32, UINT32 *, TT_POINTER_INFO *);
typedef BOOL (WINAPI *pGetPtrTouch_t)(UINT32, TT_POINTER_TOUCH_INFO *);
typedef BOOL (WINAPI *pGetPtrPen_t)(UINT32, TT_POINTER_PEN_INFO *);
typedef BOOL (WINAPI *pGetPtrFrame_t)(UINT32, UINT32 *, TT_POINTER_INFO *);

typedef struct {
    ULONG Version;
    DWORD Flags;
    union {
        struct { HMODULE LocalizedReasonModule; ULONG LocalizedReasonId; ULONG ReasonStringCount; LPWSTR *ReasonStrings; } Detailed;
        LPWSTR SimpleReasonString;
    } Reason;
} TT_REASON_CONTEXT;
typedef HANDLE (WINAPI *pPowerCreateReq_t)(TT_REASON_CONTEXT *);
typedef BOOL (WINAPI *pPowerSetReq_t)(HANDLE, int);
typedef BOOL (WINAPI *pPowerClearReq_t)(HANDLE, int);

static int g_ime_start = 0, g_ime_comp = 0, g_ime_res = 0, g_ime_end = 0;
static int g_ptr_down = 0, g_ptr_update = 0, g_ptr_up = 0;
static UINT32 g_last_ptr_id = 0;

static LRESULT CALLBACK test_wndproc(HWND h, UINT msg, WPARAM wp, LPARAM lp)
{
    switch (msg) {
    case WM_IME_STARTCOMPOSITION: g_ime_start++; break;
    case WM_IME_COMPOSITION:
        g_ime_comp++;
        if (lp & GCS_RESULTSTR) g_ime_res++;
        break;
    case WM_IME_ENDCOMPOSITION: g_ime_end++; break;
    case 0x0246 /* WM_POINTERDOWN */: g_ptr_down++; g_last_ptr_id = (UINT32)(wp & 0xFFFFu); return 0;
    case 0x0245 /* WM_POINTERUPDATE */: g_ptr_update++; g_last_ptr_id = (UINT32)(wp & 0xFFFFu); return 0;
    case 0x0247 /* WM_POINTERUP */: g_ptr_up++; g_last_ptr_id = (UINT32)(wp & 0xFFFFu); return 0;
    }
    return DefWindowProcW(h, msg, wp, lp);
}

static void pump_msgs(void)
{
    MSG m;
    while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) {
        TranslateMessage(&m);
        DispatchMessageW(&m);
    }
}

/* ---- 1. CJK IME ---- */
static void test_ime(HWND hwnd)
{
    HIMC himc = ImmGetContext(hwnd);
    CHECK(himc != NULL, "ImmGetContext returned NULL");
    if (!himc) return;

    CHECK(ImmSetOpenStatus(himc, TRUE), "ImmSetOpenStatus(TRUE)");
    CHECK(ImmGetOpenStatus(himc), "ImmGetOpenStatus == TRUE");

    /* Composition window & probing */
    COMPOSITIONFORM cf;
    memset(&cf, 0, sizeof cf);
    cf.dwStyle = CFS_RECT;
    cf.ptCurrentPos.x = 24;
    cf.ptCurrentPos.y = 32;
    cf.rcArea.left = 20; cf.rcArea.top = 30; cf.rcArea.right = 200; cf.rcArea.bottom = 54;
    CHECK(ImmSetCompositionWindow(himc, &cf), "ImmSetCompositionWindow");
    COMPOSITIONFORM cf_out;
    memset(&cf_out, 0, sizeof cf_out);
    CHECK(ImmGetCompositionWindow(himc, &cf_out), "ImmGetCompositionWindow");
    CHECK(cf_out.dwStyle == CFS_RECT && cf_out.ptCurrentPos.x == 24 && cf_out.ptCurrentPos.y == 32,
          "ImmGetCompositionWindow round-trip style=%lu pt=(%ld,%ld)", cf_out.dwStyle, cf_out.ptCurrentPos.x, cf_out.ptCurrentPos.y);
    CHECK(!ImmSetCompositionWindow(himc, (LPCOMPOSITIONFORM)(uintptr_t)0x10), "ImmSetCompositionWindow bad ptr");
    CHECK(!ImmGetCompositionWindow(himc, (COMPOSITIONFORM *)(uintptr_t)0x10), "ImmGetCompositionWindow bad ptr");

    /* Candidate window (CFS_EXCLUDE) & probing */
    CANDIDATEFORM cand;
    memset(&cand, 0, sizeof cand);
    cand.dwIndex = 0;
    cand.dwStyle = CFS_EXCLUDE;
    cand.ptCurrentPos.x = 40;
    cand.ptCurrentPos.y = 60;
    cand.rcArea.left = 40; cand.rcArea.top = 60; cand.rcArea.right = 120; cand.rcArea.bottom = 84;
    CHECK(ImmSetCandidateWindow(himc, &cand), "ImmSetCandidateWindow CFS_EXCLUDE");
    CANDIDATEFORM cand_out;
    memset(&cand_out, 0, sizeof cand_out);
    CHECK(ImmGetCandidateWindow(himc, 0, &cand_out), "ImmGetCandidateWindow");
    CHECK(cand_out.dwStyle == CFS_EXCLUDE && cand_out.ptCurrentPos.x == 40 && cand_out.ptCurrentPos.y == 60,
          "ImmGetCandidateWindow round-trip style=%lu", cand_out.dwStyle);
    CHECK(!ImmSetCandidateWindow(himc, (LPCANDIDATEFORM)(uintptr_t)0x10), "ImmSetCandidateWindow bad ptr");
    CHECK(!ImmGetCandidateWindow(himc, 0, (CANDIDATEFORM *)(uintptr_t)0x10), "ImmGetCandidateWindow bad ptr");

    /* CJK composition string round-trip + complete */
    WCHAR cjk[] = { 0x4E2D, 0x6587, 0x6D4B, 0x8BD5, 0 }; /* "中文测试" */
    g_ime_start = g_ime_comp = g_ime_res = g_ime_end = 0;
    CHECK(ImmSetCompositionStringW(himc, SCS_SETSTR, cjk, 4 * sizeof(WCHAR), NULL, 0), "ImmSetCompositionStringW CJK");
    LONG bytes = ImmGetCompositionStringW(himc, GCS_COMPSTR, NULL, 0);
    CHECK(bytes == (LONG)(4 * sizeof(WCHAR)), "GCS_COMPSTR size=%ld", bytes);
    WCHAR got[16];
    memset(got, 0, sizeof got);
    CHECK(ImmGetCompositionStringW(himc, GCS_COMPSTR, got, sizeof got) == bytes, "GCS_COMPSTR read");
    CHECK(memcmp(got, cjk, 4 * sizeof(WCHAR)) == 0, "GCS_COMPSTR content match");
    CHECK(ImmGetCompositionStringW(himc, GCS_CURSORPOS, NULL, 0) == 4, "GCS_CURSORPOS == 4");
    CHECK(ImmGetCompositionStringW(himc, GCS_COMPATTR, NULL, 0) == 4, "GCS_COMPATTR size == 4");
    CHECK(ImmGetCompositionStringW(himc, GCS_COMPSTR, (void *)(uintptr_t)0x10, 16) == IMM_ERROR_GENERAL,
          "ImmGetCompositionStringW bad ptr -> IMM_ERROR_GENERAL");
    CHECK(!ImmSetCompositionStringW(himc, SCS_SETSTR, (void *)(uintptr_t)0x10, 8, NULL, 0),
          "ImmSetCompositionStringW bad ptr");

    /* Complete composition -> result string + WM_IME_COMPOSITION(GCS_RESULTSTR) + WM_IME_ENDCOMPOSITION */
    CHECK(ImmNotifyIME(himc, NI_COMPOSITIONSTR, CPS_COMPLETE, 0), "ImmNotifyIME CPS_COMPLETE");
    LONG rbytes = ImmGetCompositionStringW(himc, GCS_RESULTSTR, NULL, 0);
    CHECK(rbytes == (LONG)(4 * sizeof(WCHAR)), "GCS_RESULTSTR size=%ld", rbytes);
    memset(got, 0, sizeof got);
    CHECK(ImmGetCompositionStringW(himc, GCS_RESULTSTR, got, sizeof got) == rbytes && memcmp(got, cjk, rbytes) == 0,
          "GCS_RESULTSTR content match");
    CHECK(g_ime_start >= 1 && g_ime_comp >= 1 && g_ime_res >= 1,
          "IME messages start=%d comp=%d res=%d end=%d", g_ime_start, g_ime_comp, g_ime_res, g_ime_end);

    ImmReleaseContext(hwnd, himc);
}

/* ---- 2. Rich Clipboard ---- */
static void test_clipboard(HWND hwnd)
{
    SetLastError(0);
    CHECK(!OpenClipboard((HWND)(uintptr_t)0xDEADBEEF) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE,
          "OpenClipboard bad hwnd -> ERROR_INVALID_WINDOW_HANDLE (err=%lu)", GetLastError());

    /* CF_UNICODETEXT -> CF_TEXT synthesis + self-paste */
    CHECK(OpenClipboard(hwnd), "OpenClipboard 1");
    CHECK(EmptyClipboard(), "EmptyClipboard 1");
    const WCHAR text[] = L"Titania Wayland P5B1\r\nLine2";
    HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, sizeof text);
    CHECK(hg != NULL, "GlobalAlloc text");
    if (hg) {
        memcpy(GlobalLock(hg), text, sizeof text);
        GlobalUnlock(hg);
        CHECK(SetClipboardData(CF_UNICODETEXT, hg) != NULL, "SetClipboardData CF_UNICODETEXT");
    }
    CHECK(CloseClipboard(), "CloseClipboard 1");

    CHECK(OpenClipboard(hwnd), "OpenClipboard 2 (self-paste)");
    HANDLE h_uni = GetClipboardData(CF_UNICODETEXT);
    CHECK(h_uni != NULL, "GetClipboardData CF_UNICODETEXT");
    if (h_uni) {
        const WCHAR *p = (const WCHAR *)GlobalLock(h_uni);
        CHECK(p && wcscmp(p, text) == 0, "CF_UNICODETEXT round-trip");
        GlobalUnlock(h_uni);
    }
    HANDLE h_ansi = GetClipboardData(CF_TEXT);
    CHECK(h_ansi != NULL, "GetClipboardData synthesized CF_TEXT");
    if (h_ansi) {
        const char *p = (const char *)GlobalLock(h_ansi);
        CHECK(p && strcmp(p, "Titania Wayland P5B1\r\nLine2") == 0, "CF_TEXT synthesis");
        GlobalUnlock(h_ansi);
    }

    /* CF_DIB -> CF_DIBV5 synthesis */
    CHECK(EmptyClipboard(), "EmptyClipboard DIB");
    size_t dib_sz = sizeof(BITMAPINFOHEADER) + 2 * 2 * 4;
    HGLOBAL hdib = GlobalAlloc(GMEM_MOVEABLE, dib_sz);
    CHECK(hdib != NULL, "GlobalAlloc DIB");
    if (hdib) {
        BYTE *b = (BYTE *)GlobalLock(hdib);
        memset(b, 0, dib_sz);
        BITMAPINFOHEADER *bh = (BITMAPINFOHEADER *)b;
        bh->biSize = sizeof(BITMAPINFOHEADER);
        bh->biWidth = 2;
        bh->biHeight = 2;
        bh->biPlanes = 1;
        bh->biBitCount = 32;
        bh->biCompression = BI_RGB;
        bh->biSizeImage = 16;
        uint32_t *px = (uint32_t *)(b + sizeof(BITMAPINFOHEADER));
        px[0] = 0xFF112233u; px[1] = 0xFF445566u; px[2] = 0xFF778899u; px[3] = 0xFFAABBCCu;
        GlobalUnlock(hdib);
        CHECK(SetClipboardData(CF_DIB, hdib) != NULL, "SetClipboardData CF_DIB");
    }
    CHECK(CloseClipboard(), "CloseClipboard DIB");

    CHECK(OpenClipboard(hwnd), "OpenClipboard DIB read");
    HANDLE hv5 = GetClipboardData(CF_DIBV5);
    CHECK(hv5 != NULL, "GetClipboardData synthesized CF_DIBV5");
    if (hv5) {
        const BYTE *v5 = (const BYTE *)GlobalLock(hv5);
        SIZE_T v5sz = GlobalSize(hv5);
        DWORD hdr_sz = 0;
        if (v5 && v5sz >= 124) memcpy(&hdr_sz, v5, 4);
        CHECK(v5 && v5sz >= 124 + 16 && hdr_sz == 124, "CF_DIBV5 header size=%lu total=%lu", hdr_sz, (unsigned long)v5sz);
        GlobalUnlock(hv5);
    }

    /* CF_HDROP round-trip */
    CHECK(EmptyClipboard(), "EmptyClipboard HDROP");
    const WCHAR files[] = L"C:\\temp\\a.txt\0C:\\temp\\b.txt\0";
    size_t drop_sz = 20 + sizeof files;
    HGLOBAL hdrop = GlobalAlloc(GMEM_MOVEABLE, drop_sz);
    CHECK(hdrop != NULL, "GlobalAlloc HDROP");
    if (hdrop) {
        BYTE *b = (BYTE *)GlobalLock(hdrop);
        memset(b, 0, drop_sz);
        DWORD off = 20, wide = 1;
        memcpy(b, &off, 4);
        memcpy(b + 16, &wide, 4);
        memcpy(b + 20, files, sizeof files);
        GlobalUnlock(hdrop);
        CHECK(SetClipboardData(CF_HDROP, hdrop) != NULL, "SetClipboardData CF_HDROP");
    }
    /* HTML Format round-trip alongside CF_HDROP */
    UINT cf_html = RegisterClipboardFormatW(L"HTML Format");
    CHECK(cf_html >= 0xC000u, "RegisterClipboardFormatW HTML Format = 0x%X", cf_html);
    const char html[] = "Version:0.9\r\nStartHTML:0000000097\r\nEndHTML:0000000148\r\nStartFragment:0000000111\r\nEndFragment:0000000134\r\n<html><body><!--StartFragment--><b>Hi</b><!--EndFragment--></body></html>";
    HGLOBAL hhtml = GlobalAlloc(GMEM_MOVEABLE, sizeof html);
    if (hhtml) {
        memcpy(GlobalLock(hhtml), html, sizeof html);
        GlobalUnlock(hhtml);
        CHECK(SetClipboardData(cf_html, hhtml) != NULL, "SetClipboardData HTML Format");
    }
    CHECK(CloseClipboard(), "CloseClipboard HDROP+HTML");

    CHECK(OpenClipboard(hwnd), "OpenClipboard HDROP+HTML read");
    HDROP rd = (HDROP)GetClipboardData(CF_HDROP);
    CHECK(rd != NULL, "GetClipboardData CF_HDROP");
    if (rd) {
        CHECK(DragQueryFileW(rd, 0xFFFFFFFFu, NULL, 0) == 2, "DragQueryFileW count == 2");
        WCHAR p0[64] = {0}, p1[64] = {0};
        CHECK(DragQueryFileW(rd, 0, p0, 64) > 0 && wcscmp(p0, L"C:\\temp\\a.txt") == 0, "DragQueryFileW[0]");
        CHECK(DragQueryFileW(rd, 1, p1, 64) > 0 && wcscmp(p1, L"C:\\temp\\b.txt") == 0, "DragQueryFileW[1]");
    }
    HANDLE rh = GetClipboardData(cf_html);
    CHECK(rh != NULL, "GetClipboardData HTML Format");
    if (rh) {
        const char *p = (const char *)GlobalLock(rh);
        CHECK(p && strstr(p, "<b>Hi</b>") != NULL, "HTML Format round-trip");
        GlobalUnlock(rh);
    }
    CHECK(EmptyClipboard(), "EmptyClipboard cleanup");
    CHECK(CloseClipboard(), "CloseClipboard cleanup");
}

/* ---- 3. Pen / Touch WM_POINTER ---- */
static void test_pointer(HWND hwnd)
{
    /* Verify exact Win11 dual-arch struct sizes */
#if defined(_WIN64)
    CHECK(sizeof(TT_POINTER_INFO) == 96, "x64 POINTER_INFO size=%zu", sizeof(TT_POINTER_INFO));
    CHECK(sizeof(TT_POINTER_TOUCH_INFO) == 144, "x64 POINTER_TOUCH_INFO size=%zu", sizeof(TT_POINTER_TOUCH_INFO));
    CHECK(sizeof(TT_POINTER_PEN_INFO) == 120, "x64 POINTER_PEN_INFO size=%zu", sizeof(TT_POINTER_PEN_INFO));
    CHECK(sizeof(TT_POINTER_TYPE_INFO) == 152, "x64 POINTER_TYPE_INFO size=%zu", sizeof(TT_POINTER_TYPE_INFO));
#else
    CHECK(sizeof(TT_POINTER_INFO) == 88, "i386 POINTER_INFO size=%zu", sizeof(TT_POINTER_INFO));
    CHECK(sizeof(TT_POINTER_TOUCH_INFO) == 136, "i386 POINTER_TOUCH_INFO size=%zu", sizeof(TT_POINTER_TOUCH_INFO));
    CHECK(sizeof(TT_POINTER_PEN_INFO) == 112, "i386 POINTER_PEN_INFO size=%zu", sizeof(TT_POINTER_PEN_INFO));
    CHECK(sizeof(TT_POINTER_TYPE_INFO) == 144, "i386 POINTER_TYPE_INFO size=%zu", sizeof(TT_POINTER_TYPE_INFO));
#endif

    HMODULE u32 = GetModuleHandleW(L"user32.dll");
    pEnableMIP_t pEnableMIP = (pEnableMIP_t)GetProcAddress(u32, "EnableMouseInPointer");
    pIsMIPEnabled_t pIsMIP = (pIsMIPEnabled_t)GetProcAddress(u32, "IsMouseInPointerEnabled");
    pGetPtrType_t pGetType = (pGetPtrType_t)GetProcAddress(u32, "GetPointerType");
    pGetPtrInfo_t pGetInfo = (pGetPtrInfo_t)GetProcAddress(u32, "GetPointerInfo");
    pGetPtrInfoHist_t pGetHist = (pGetPtrInfoHist_t)GetProcAddress(u32, "GetPointerInfoHistory");
    pGetPtrTouch_t pGetTouch = (pGetPtrTouch_t)GetProcAddress(u32, "GetPointerTouchInfo");
    pGetPtrPen_t pGetPen = (pGetPtrPen_t)GetProcAddress(u32, "GetPointerPenInfo");
    pGetPtrFrame_t pGetFrame = (pGetPtrFrame_t)GetProcAddress(u32, "GetPointerFrameInfo");
    pCreateSynthDev_t pCreateDev = (pCreateSynthDev_t)GetProcAddress(u32, "CreateSyntheticPointerDevice");
    pInjectSynth_t pInject = (pInjectSynth_t)GetProcAddress(u32, "InjectSyntheticPointerInput");
    pDestroySynthDev_t pDestroyDev = (pDestroySynthDev_t)GetProcAddress(u32, "DestroySyntheticPointerDevice");
    CHECK(pEnableMIP && pIsMIP && pGetType && pGetInfo && pGetHist && pGetTouch && pGetPen && pGetFrame && pCreateDev && pInject && pDestroyDev,
          "all WM_POINTER exports present");
    if (!pEnableMIP || !pIsMIP || !pGetType || !pGetInfo || !pGetHist || !pGetTouch || !pGetPen || !pGetFrame || !pCreateDev || !pInject || !pDestroyDev) return;

    /* EnableMouseInPointer / IsMouseInPointerEnabled */
    CHECK(!pIsMIP(), "IsMouseInPointerEnabled initially FALSE");
    CHECK(pEnableMIP(TRUE), "EnableMouseInPointer(TRUE)");
    CHECK(pIsMIP(), "IsMouseInPointerEnabled == TRUE");
    SetLastError(0);
    CHECK(!pEnableMIP(FALSE) && GetLastError() == ERROR_ACCESS_DENIED, "EnableMouseInPointer flip denied (err=%lu)", GetLastError());

    /* GetPointerType probing (including id==1 bad-pointer regression!) */
    DWORD ptype = 0;
    CHECK(pGetType(1, &ptype) && ptype == PT_MOUSE, "GetPointerType(1) == PT_MOUSE (%lu)", ptype);
    SetLastError(0);
    CHECK(!pGetType(1, (DWORD *)(uintptr_t)0x10) && GetLastError() == ERROR_NOACCESS,
          "GetPointerType(1, bad_ptr) -> ERROR_NOACCESS (err=%lu)", GetLastError());
    SetLastError(0);
    CHECK(!pGetType(0, &ptype) && GetLastError() == ERROR_INVALID_PARAMETER, "GetPointerType(0) invalid");
    SetLastError(0);
    CHECK(!pGetType(12345, &ptype) && GetLastError() == ERROR_INVALID_PARAMETER, "GetPointerType(unknown) invalid");

    /* Bad-pointer & invalid-ID probing on GetPointer* */
    TT_POINTER_INFO pi;
    TT_POINTER_TOUCH_INFO pti;
    TT_POINTER_PEN_INFO ppi;
    UINT32 cnt = 1;
    SetLastError(0);
    CHECK(!pGetInfo(0, &pi) && GetLastError() == ERROR_INVALID_PARAMETER, "GetPointerInfo(0)");
    SetLastError(0);
    CHECK(!pGetInfo(1, (TT_POINTER_INFO *)(uintptr_t)0x10) && GetLastError() == ERROR_NOACCESS, "GetPointerInfo bad ptr");
    SetLastError(0);
    CHECK(!pGetTouch(12345, &pti) && GetLastError() == ERROR_INVALID_PARAMETER, "GetPointerTouchInfo unknown");
    SetLastError(0);
    CHECK(!pGetPen(12345, &ppi) && GetLastError() == ERROR_INVALID_PARAMETER, "GetPointerPenInfo unknown");
    SetLastError(0);
    CHECK(!pGetHist(12345, &cnt, &pi) && GetLastError() == ERROR_INVALID_PARAMETER, "GetPointerInfoHistory unknown");
    SetLastError(0);
    CHECK(!pGetFrame(12345, &cnt, &pi) && GetLastError() == ERROR_INVALID_PARAMETER, "GetPointerFrameInfo unknown");

    /* Synthetic touch injection + query round-trip */
    HANDLE hTouchDev = pCreateDev(PT_TOUCH, 2, 1 /* POINTER_FEEDBACK_DEFAULT */);
    CHECK(hTouchDev != NULL, "CreateSyntheticPointerDevice PT_TOUCH");
    if (hTouchDev) {
        g_ptr_down = g_ptr_update = g_ptr_up = 0;
        TT_POINTER_TYPE_INFO item;
        memset(&item, 0, sizeof item);
        item.type = PT_TOUCH;
        item.touchInfo.pointerInfo.pointerType = PT_TOUCH;
        item.touchInfo.pointerInfo.pointerId = 42;
        item.touchInfo.pointerInfo.hwndTarget = hwnd;
        item.touchInfo.pointerInfo.pointerFlags = 0x00010000u | 0x00000001u | 0x00000002u | 0x00000004u | 0x00002000u; /* DOWN|NEW|INRANGE|INCONTACT|PRIMARY */
        item.touchInfo.pointerInfo.ptPixelLocation.x = 50;
        item.touchInfo.pointerInfo.ptPixelLocation.y = 60;
        item.touchInfo.touchMask = 1; /* TOUCH_MASK_CONTACTAREA */
        item.touchInfo.rcContact.left = 45; item.touchInfo.rcContact.top = 55;
        item.touchInfo.rcContact.right = 55; item.touchInfo.rcContact.bottom = 65;
        CHECK(pInject(hTouchDev, &item, 1), "Inject touch DOWN");
        item.touchInfo.pointerInfo.pointerFlags = 0x00020000u | 0x00000002u | 0x00000004u | 0x00002000u; /* UPDATE */
        item.touchInfo.pointerInfo.ptPixelLocation.x = 70;
        CHECK(pInject(hTouchDev, &item, 1), "Inject touch UPDATE");
        pump_msgs();
        CHECK(g_ptr_down >= 1 && g_ptr_update >= 1 && g_last_ptr_id == 42, "touch WM_POINTER messages down=%d upd=%d id=%u", g_ptr_down, g_ptr_update, g_last_ptr_id);

        ptype = 0;
        CHECK(pGetType(42, &ptype) && ptype == PT_TOUCH, "GetPointerType(42) == PT_TOUCH");
        memset(&pi, 0, sizeof pi);
        CHECK(pGetInfo(42, &pi) && pi.pointerId == 42 && pi.ptPixelLocation.x == 70, "GetPointerInfo(42)");
        memset(&pti, 0, sizeof pti);
        CHECK(pGetTouch(42, &pti) && pti.pointerInfo.pointerId == 42 && pti.rcContact.left == 45, "GetPointerTouchInfo(42)");
        TT_POINTER_INFO hist[4];
        cnt = 4;
        CHECK(pGetHist(42, &cnt, hist) && cnt == 2 && hist[0].ptPixelLocation.x == 70 && hist[1].ptPixelLocation.x == 50,
              "GetPointerInfoHistory(42) cnt=%u", cnt);
        cnt = 4;
        CHECK(pGetFrame(42, &cnt, hist) && cnt == 1 && hist[0].pointerId == 42, "GetPointerFrameInfo(42) cnt=%u", cnt);

        item.touchInfo.pointerInfo.pointerFlags = 0x00040000u; /* UP */
        CHECK(pInject(hTouchDev, &item, 1), "Inject touch UP");
        pump_msgs();
        CHECK(g_ptr_up >= 1, "touch WM_POINTERUP");
        pDestroyDev(hTouchDev);
    }

    /* Synthetic pen injection + GetPointerPenInfo round-trip */
    HANDLE hPenDev = pCreateDev(PT_PEN, 1, 1);
    CHECK(hPenDev != NULL, "CreateSyntheticPointerDevice PT_PEN");
    if (hPenDev) {
        TT_POINTER_TYPE_INFO item;
        memset(&item, 0, sizeof item);
        item.type = PT_PEN;
        item.penInfo.pointerInfo.pointerType = PT_PEN;
        item.penInfo.pointerInfo.pointerId = 77;
        item.penInfo.pointerInfo.hwndTarget = hwnd;
        item.penInfo.pointerInfo.pointerFlags = 0x00010000u | 0x00000002u | 0x00000004u | 0x00002000u;
        item.penInfo.pointerInfo.ptPixelLocation.x = 80;
        item.penInfo.pointerInfo.ptPixelLocation.y = 90;
        item.penInfo.penFlags = 4; /* PEN_FLAG_ERASER */
        item.penInfo.penMask = 0xF;
        item.penInfo.pressure = 512;
        item.penInfo.rotation = 45;
        item.penInfo.tiltX = 15;
        item.penInfo.tiltY = -10;
        CHECK(pInject(hPenDev, &item, 1), "Inject pen DOWN");
        pump_msgs();
        ptype = 0;
        CHECK(pGetType(77, &ptype) && ptype == PT_PEN, "GetPointerType(77) == PT_PEN");
        memset(&ppi, 0, sizeof ppi);
        CHECK(pGetPen(77, &ppi) && ppi.pressure == 512 && ppi.tiltX == 15 && ppi.tiltY == -10 && ppi.rotation == 45 && (ppi.penFlags & 4),
              "GetPointerPenInfo(77) p=%u tx=%d ty=%d rot=%u", ppi.pressure, ppi.tiltX, ppi.tiltY, ppi.rotation);
        pDestroyDev(hPenDev);
        /* Destroyed synthetic device handle must be rejected by InjectSyntheticPointerInput */
        SetLastError(0);
        CHECK(!pInject(hPenDev, &item, 1) && GetLastError() == ERROR_INVALID_PARAMETER,
              "InjectSyntheticPointerInput on destroyed device -> ERROR_INVALID_PARAMETER (err=%lu)", GetLastError());
    }
    /* Non-synthetic / bogus handle must be ignored by DestroySyntheticPointerDevice and rejected by Inject */
    pDestroyDev((HANDLE)(uintptr_t)0x50440001u);
    {
        TT_POINTER_TYPE_INFO bad_item;
        memset(&bad_item, 0, sizeof bad_item);
        bad_item.type = PT_TOUCH;
        bad_item.touchInfo.pointerInfo.pointerFlags = 0x00010000u;
        SetLastError(0);
        CHECK(!pInject((HANDLE)(uintptr_t)0x50440001u, &bad_item, 1) && GetLastError() == ERROR_INVALID_PARAMETER,
              "InjectSyntheticPointerInput on non-synthetic handle rejected");
    }
}

/* ---- 4. Global Hotkeys ---- */
static DWORD WINAPI hotkey_worker(void *param)
{
    HWND other = (HWND)param;
    SetLastError(0);
    if (RegisterHotKey(other, 99, MOD_ALT, 'Q') || GetLastError() != ERROR_WINDOW_OF_OTHER_THREAD)
        return 1;
    if (!RegisterHotKey(NULL, 500, MOD_SHIFT | MOD_WIN | MOD_NOREPEAT, 'J'))
        return 2;
    /* Exit WITHOUT calling UnregisterHotKey: runtime must clean up dead thread's hotkeys */
    return 0;
}

static void test_hotkeys(HWND hwnd)
{
    /* Bad HWND & invalid flags */
    SetLastError(0);
    CHECK(!RegisterHotKey((HWND)(uintptr_t)0xDEADBEEF, 1, MOD_ALT, 'A') && GetLastError() == ERROR_INVALID_WINDOW_HANDLE,
          "RegisterHotKey bad hwnd (err=%lu)", GetLastError());
    SetLastError(0);
    CHECK(!RegisterHotKey(hwnd, 1, 0x0100u, 'A') && GetLastError() == ERROR_INVALID_FLAGS,
          "RegisterHotKey invalid mods (err=%lu)", GetLastError());

    /* Register with MOD_NOREPEAT */
    CHECK(RegisterHotKey(hwnd, 10, MOD_CONTROL | MOD_ALT | MOD_NOREPEAT, 'K'), "RegisterHotKey Ctrl+Alt+K");

    /* Duplicate conflict (same combo, different id / NULL hwnd / same id) */
    SetLastError(0);
    CHECK(!RegisterHotKey(hwnd, 11, MOD_CONTROL | MOD_ALT, 'K') && GetLastError() == ERROR_HOTKEY_ALREADY_REGISTERED,
          "duplicate combo different id -> ERROR_HOTKEY_ALREADY_REGISTERED (err=%lu)", GetLastError());
    SetLastError(0);
    CHECK(!RegisterHotKey(NULL, 12, MOD_CONTROL | MOD_ALT, 'K') && GetLastError() == ERROR_HOTKEY_ALREADY_REGISTERED,
          "duplicate combo NULL hwnd -> ERROR_HOTKEY_ALREADY_REGISTERED");
    SetLastError(0);
    CHECK(!RegisterHotKey(hwnd, 10, MOD_CONTROL | MOD_ALT, 'K') && GetLastError() == ERROR_HOTKEY_ALREADY_REGISTERED,
          "duplicate combo same id -> ERROR_HOTKEY_ALREADY_REGISTERED");

    /* Unregister & double-unregister */
    CHECK(UnregisterHotKey(hwnd, 10), "UnregisterHotKey 10");
    SetLastError(0);
    CHECK(!UnregisterHotKey(hwnd, 10) && GetLastError() == ERROR_HOTKEY_NOT_REGISTERED,
          "double UnregisterHotKey -> ERROR_HOTKEY_NOT_REGISTERED (err=%lu)", GetLastError());

    /* DestroyWindow cleanup */
    HWND h2 = CreateWindowExW(0, L"P5B1TestClass", L"h2", WS_OVERLAPPEDWINDOW, 0, 0, 100, 100, NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(h2 != NULL, "CreateWindow h2");
    if (h2) {
        CHECK(RegisterHotKey(h2, 20, MOD_CONTROL | MOD_SHIFT, 'M'), "RegisterHotKey on h2");
        DestroyWindow(h2);
        CHECK(RegisterHotKey(hwnd, 21, MOD_CONTROL | MOD_SHIFT, 'M'), "re-register combo after DestroyWindow(h2)");
        CHECK(UnregisterHotKey(hwnd, 21), "UnregisterHotKey 21");
    }

    /* Other-thread ownership check & thread-exit cleanup */
    HANDLE th = CreateThread(NULL, 0, hotkey_worker, hwnd, 0, NULL);
    CHECK(th != NULL, "CreateThread hotkey_worker");
    if (th) {
        CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "hotkey_worker exited");
        DWORD code = 99;
        GetExitCodeThread(th, &code);
        CHECK(code == 0, "hotkey_worker status=%lu", code);
        CloseHandle(th);
        CHECK(RegisterHotKey(NULL, 501, MOD_SHIFT | MOD_WIN, 'J'), "combo freed after worker thread exit");
        CHECK(UnregisterHotKey(NULL, 501), "UnregisterHotKey 501");
    }

    /* Rapid register/unregister churn (exercises monotonic portal snapshot gen & empty-while-creating cleanup) */
    for (int i = 0; i < 16; i++) {
        CHECK(RegisterHotKey(hwnd, 600 + i, MOD_CONTROL | MOD_ALT, 'A' + (i % 10)), "churn RegisterHotKey %d", i);
        CHECK(UnregisterHotKey(hwnd, 600 + i), "churn UnregisterHotKey %d", i);
    }
}

typedef struct {
    HANDLE pr;
    pPowerSetReq_t pSet;
    pPowerClearReq_t pClear;
} PowerRaceArg;

static DWORD WINAPI power_race_worker(void *p)
{
    PowerRaceArg *a = (PowerRaceArg *)p;
    for (int i = 0; i < 64; i++) {
        if (!a->pSet(a->pr, 0)) return 1;
        if (!a->pClear(a->pr, 0)) return 2;
        if (!a->pSet(a->pr, 1)) return 3;
        if (!a->pClear(a->pr, 1)) return 4;
    }
    return 0;
}

/* ---- 5. Idle / Sleep Inhibition (SetThreadExecutionState + PowerRequest) ---- */
static DWORD WINAPI exec_state_worker(void *p)
{
    (void)p;
    DWORD prev = SetThreadExecutionState(ES_CONTINUOUS | ES_DISPLAY_REQUIRED | ES_SYSTEM_REQUIRED);
    if (prev != ES_CONTINUOUS) return 1;
    DWORD prev2 = SetThreadExecutionState(ES_CONTINUOUS | ES_SYSTEM_REQUIRED);
    if (prev2 != (ES_CONTINUOUS | ES_DISPLAY_REQUIRED | ES_SYSTEM_REQUIRED)) return 2;
    /* Exit while holding ES_CONTINUOUS | ES_SYSTEM_REQUIRED to exercise pthread key cleanup */
    return 0;
}

static void test_execution_state(void)
{
    /* Initial state & one-shot preservation */
    CHECK(SetThreadExecutionState(ES_CONTINUOUS) == ES_CONTINUOUS, "initial ES_CONTINUOUS");
    CHECK(SetThreadExecutionState(ES_DISPLAY_REQUIRED) == ES_CONTINUOUS, "one-shot ES_DISPLAY_REQUIRED");
    CHECK(SetThreadExecutionState(ES_SYSTEM_REQUIRED) == ES_CONTINUOUS, "one-shot ES_SYSTEM_REQUIRED");
    CHECK(SetThreadExecutionState(ES_CONTINUOUS) == ES_CONTINUOUS, "still ES_CONTINUOUS after one-shots");

    /* Continuous transitions & previous-state return values */
    CHECK(SetThreadExecutionState(ES_CONTINUOUS | ES_DISPLAY_REQUIRED) == ES_CONTINUOUS, "set DISPLAY");
    CHECK(SetThreadExecutionState(ES_CONTINUOUS | ES_DISPLAY_REQUIRED | ES_SYSTEM_REQUIRED) == (ES_CONTINUOUS | ES_DISPLAY_REQUIRED),
          "set DISPLAY|SYSTEM");
    CHECK(SetThreadExecutionState(ES_CONTINUOUS | ES_AWAYMODE_REQUIRED | ES_SYSTEM_REQUIRED) == (ES_CONTINUOUS | ES_DISPLAY_REQUIRED | ES_SYSTEM_REQUIRED),
          "set AWAYMODE|SYSTEM");

    /* Invalid flags */
    SetLastError(0);
    CHECK(SetThreadExecutionState(ES_AWAYMODE_REQUIRED) == 0 && GetLastError() == ERROR_INVALID_PARAMETER,
          "ES_AWAYMODE_REQUIRED without ES_CONTINUOUS fails");
    SetLastError(0);
    CHECK(SetThreadExecutionState(0x00000004u /* ES_USER_PRESENT */) == 0 && GetLastError() == ERROR_INVALID_PARAMETER,
          "ES_USER_PRESENT fails on Win11");
    SetLastError(0);
    CHECK(SetThreadExecutionState(0x00000010u) == 0 && GetLastError() == ERROR_INVALID_PARAMETER,
          "unknown execution state bit fails");

    /* Worker thread isolation & thread-exit release */
    HANDLE th = CreateThread(NULL, 0, exec_state_worker, NULL, 0, NULL);
    CHECK(th != NULL, "CreateThread exec_state_worker");
    if (th) {
        CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "exec_state_worker exited");
        DWORD code = 99;
        GetExitCodeThread(th, &code);
        CHECK(code == 0, "exec_state_worker code=%lu", code);
        CloseHandle(th);
    }

    /* Main thread state unaffected by worker thread */
    CHECK(SetThreadExecutionState(ES_CONTINUOUS) == (ES_CONTINUOUS | ES_AWAYMODE_REQUIRED | ES_SYSTEM_REQUIRED),
          "clear back to ES_CONTINUOUS");
    CHECK(SetThreadExecutionState(ES_CONTINUOUS) == ES_CONTINUOUS, "cleared state verified");

    /* PowerCreateRequest / PowerSetRequest / PowerClearRequest */
    HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
    pPowerCreateReq_t pCreate = (pPowerCreateReq_t)GetProcAddress(k32, "PowerCreateRequest");
    pPowerSetReq_t pSet = (pPowerSetReq_t)GetProcAddress(k32, "PowerSetRequest");
    pPowerClearReq_t pClear = (pPowerClearReq_t)GetProcAddress(k32, "PowerClearRequest");
    CHECK(pCreate && pSet && pClear, "Power*Request exports present");
    if (pCreate && pSet && pClear) {
        TT_REASON_CONTEXT rc;
        memset(&rc, 0, sizeof rc);
        rc.Version = 0;
        rc.Flags = 1; /* POWER_REQUEST_CONTEXT_SIMPLE_STRING */
        rc.Reason.SimpleReasonString = (LPWSTR)L"P5B1 Test";
        HANDLE pr = pCreate(&rc);
        CHECK(pr != INVALID_HANDLE_VALUE && pr != NULL, "PowerCreateRequest");
        if (pr && pr != INVALID_HANDLE_VALUE) {
            CHECK(pSet(pr, 0 /* PowerRequestDisplayRequired */), "PowerSetRequest Display");
            CHECK(pSet(pr, 1 /* PowerRequestSystemRequired */), "PowerSetRequest System");
            CHECK(pClear(pr, 0), "PowerClearRequest Display");
            CHECK(pClear(pr, 1), "PowerClearRequest System");
            /* Concurrent Set/Clear race on shared handle (regression for unclamped paired +1/-1 holds) */
            PowerRaceArg pra = { pr, pSet, pClear };
            HANDLE pt[2];
            pt[0] = CreateThread(NULL, 0, power_race_worker, &pra, 0, NULL);
            pt[1] = CreateThread(NULL, 0, power_race_worker, &pra, 0, NULL);
            for (int i = 0; i < 2; i++) {
                CHECK(pt[i] != NULL && WaitForSingleObject(pt[i], 5000) == WAIT_OBJECT_0, "power_race_worker[%d] exited", i);
                if (pt[i]) {
                    DWORD code = 99;
                    GetExitCodeThread(pt[i], &code);
                    CHECK(code == 0, "power_race_worker[%d] code=%lu", i, code);
                    CloseHandle(pt[i]);
                }
            }
            /* Re-arm System before CloseHandle to verify destroy release */
            CHECK(pSet(pr, 1), "PowerSetRequest System before close");
            CloseHandle(pr);
        }
    }
}

int main(void)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = test_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"P5B1TestClass";
    CHECK(RegisterClassW(&wc) != 0, "RegisterClassW");

    HWND hwnd = CreateWindowExW(0, L"P5B1TestClass", L"P5B1", WS_OVERLAPPEDWINDOW, 10, 10, 200, 160, NULL, NULL, wc.hInstance, NULL);
    CHECK(hwnd != NULL, "CreateWindowExW");
    if (!hwnd) return 1;
    ShowWindow(hwnd, SW_SHOW);
    SetFocus(hwnd);
    pump_msgs();

    test_ime(hwnd);
    test_clipboard(hwnd);
    test_pointer(hwnd);
    test_hotkeys(hwnd);
    test_execution_state();

    DestroyWindow(hwnd);
    pump_msgs();

    if (g_fail) {
        fprintf(stderr, "TEST_P5B1_WAYLAND_DESKTOP_1440 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_P5B1_WAYLAND_DESKTOP_1440 OK\n");
    return 0;
}
