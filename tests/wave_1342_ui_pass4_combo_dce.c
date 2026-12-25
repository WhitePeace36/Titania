#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <imm.h>
#include <richedit.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

#ifndef WDA_NONE
#define WDA_NONE 0x00000000
#endif
#ifndef WDA_MONITOR
#define WDA_MONITOR 0x00000001
#endif
#ifndef WDA_EXCLUDEFROMCAPTURE
#define WDA_EXCLUDEFROMCAPTURE 0x00000011
#endif
#ifndef ERROR_PRIVILEGE_NOT_HELD
#define ERROR_PRIVILEGE_NOT_HELD 1314
#endif

typedef struct {
    ULONG Attributes;
    ACCESS_MASK GrantedAccess;
    ULONG HandleCount;
    ULONG PointerCount;
    ULONG PagedPoolCharge;
    ULONG NonPagedPoolCharge;
    ULONG Reserved[3];
    ULONG NameInfoSize;
    ULONG TypeInfoSize;
    ULONG SecurityDescriptorSize;
    LARGE_INTEGER CreationTime;
} OBJ_BASIC_INFO;

typedef LONG (WINAPI *NtQueryObject_t)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef BOOL (WINAPI *GetWDA_t)(HWND, DWORD *);
typedef BOOL (WINAPI *SetWDA_t)(HWND, DWORD);
typedef ULONG_PTR (WINAPI *NtUserSetWDA_t)(HWND, DWORD);
typedef HCURSOR (WINAPI *GetCursorFrameInfo_t)(HCURSOR, LPCWSTR, DWORD, DWORD *, DWORD *);

typedef struct { float _11, _12, _21, _22, _31, _32; } D2D_MAT32;
typedef BOOL (WINAPI *D2D1IsMatInv_t)(const D2D_MAT32 *);
typedef BOOL (WINAPI *D2D1InvMat_t)(D2D_MAT32 *);
typedef float (WINAPI *D2D1MaxScale_t)(const D2D_MAT32 *);
typedef float (WINAPI *D2D1Vec3Len_t)(float, float, float);
typedef HRESULT (WINAPI *D2D1CreateFactory_t)(UINT32, const GUID *, const void *, void **);

static const GUID IID_ID2D1Factory_ = { 0x06152247, 0x6f50, 0x465a, { 0x92, 0x45, 0x11, 0x8b, 0xfd, 0x3b, 0x60, 0x07 } };
static const GUID IID_IDWriteFactory_ = { 0xb859ee5a, 0xd838, 0x4b5b, { 0xa2, 0xe8, 0x1a, 0xdc, 0x7d, 0x93, 0xdb, 0x48 } };

static void *g_bad = NULL;

static void test_display_affinity(void)
{
    HMODULE u32 = GetModuleHandleA("user32.dll");
    HMODULE w32u = LoadLibraryA("win32u.dll");
    GetWDA_t pGet = (GetWDA_t)GetProcAddress(u32, "GetWindowDisplayAffinity");
    SetWDA_t pSet = (SetWDA_t)GetProcAddress(u32, "SetWindowDisplayAffinity");
    NtUserSetWDA_t pNtSet = w32u ? (NtUserSetWDA_t)GetProcAddress(w32u, "NtUserSetWindowDisplayAffinity") : NULL;
    CHECK(pGet && pSet && pNtSet, "DisplayAffinity exports missing");
    if (!pGet || !pSet || !pNtSet) return;

    HWND top = CreateWindowExA(0, "STATIC", "w1342_aff", WS_OVERLAPPEDWINDOW, 0, 0, 100, 100, NULL, NULL, NULL, NULL);
    HWND child = CreateWindowExA(0, "STATIC", "w1342_ch", WS_CHILD, 0, 0, 50, 50, top, NULL, NULL, NULL);
    CHECK(top && child, "create windows for affinity");
    if (!top || !child) return;

    DWORD aff = 0xdeadbeef;
    SetLastError(0);
    CHECK(!pGet(NULL, NULL) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE, "GetWDA(NULL,NULL) gle=%lu", GetLastError());
    SetLastError(0);
    CHECK(!pGet(top, NULL) && GetLastError() == ERROR_NOACCESS, "GetWDA(top,NULL) gle=%lu", GetLastError());
    SetLastError(0);
    CHECK(!pGet(top, (DWORD *)g_bad) && GetLastError() == ERROR_NOACCESS, "GetWDA(top,bad) gle=%lu", GetLastError());
    SetLastError(0);
    CHECK(!pGet(GetDesktopWindow(), &aff) && GetLastError() == ERROR_INVALID_PARAMETER, "GetWDA(desktop) gle=%lu", GetLastError());

    SetLastError(0);
    CHECK(!pSet(GetDesktopWindow(), WDA_MONITOR) && GetLastError() == ERROR_ACCESS_DENIED, "SetWDA(desktop) gle=%lu", GetLastError());
    SetLastError(0);
    CHECK(!pSet(child, WDA_MONITOR) && GetLastError() == ERROR_INVALID_PARAMETER, "SetWDA(child) gle=%lu", GetLastError());
    SetLastError(0);
    CHECK(!pSet(top, 2) && GetLastError() == ERROR_INVALID_PARAMETER, "SetWDA(bad flag) gle=%lu", GetLastError());

    CHECK(pSet(top, WDA_MONITOR), "SetWDA(MONITOR) gle=%lu", GetLastError());
    aff = 0xdeadbeef;
    CHECK(pGet(top, &aff) && aff == WDA_MONITOR, "GetWDA after MONITOR aff=%#lx", aff);

    CHECK(pSet(top, WDA_EXCLUDEFROMCAPTURE), "SetWDA(EXCLUDE) gle=%lu", GetLastError());
    aff = 0xdeadbeef;
    CHECK(pGet(top, &aff) && aff == WDA_EXCLUDEFROMCAPTURE, "GetWDA after EXCLUDE aff=%#lx", aff);

    CHECK(pNtSet(top, WDA_NONE) != 0, "NtUserSetWDA(NONE) gle=%lu", GetLastError());
    aff = 0xdeadbeef;
    CHECK(pGet(top, &aff) && aff == WDA_NONE, "GetWDA after NtUser NONE aff=%#lx", aff);

    DestroyWindow(top);
}

static void test_winstation_and_probes(void)
{
    NtQueryObject_t pNtQueryObject = (NtQueryObject_t)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtQueryObject");
    CHECK(pNtQueryObject != NULL, "NtQueryObject");

    /* Pass-2 #9: ACCESS_SYSTEM_SECURITY & invalid-only access masks */
    SetLastError(0);
    CHECK(!CreateWindowStationA("w1342_ws_sec", 0, ACCESS_SYSTEM_SECURITY, NULL) && GetLastError() == ERROR_PRIVILEGE_NOT_HELD,
          "CreateWinsta(ACCESS_SYSTEM_SECURITY) gle=%lu", GetLastError());
    SetLastError(0);
    CHECK(!OpenDesktopA("Default", 0, FALSE, ACCESS_SYSTEM_SECURITY) && GetLastError() == ERROR_PRIVILEGE_NOT_HELD,
          "OpenDesktop(ACCESS_SYSTEM_SECURITY) gle=%lu", GetLastError());
    SetLastError(0);
    CHECK(!OpenInputDesktop(0, FALSE, ACCESS_SYSTEM_SECURITY) && GetLastError() == ERROR_PRIVILEGE_NOT_HELD,
          "OpenInputDesktop(ACCESS_SYSTEM_SECURITY) gle=%lu", GetLastError());
    SetLastError(0);
    CHECK(!OpenDesktopA("Default", 0, FALSE, 0x0000FC00u) && GetLastError() == ERROR_ACCESS_DENIED,
          "OpenDesktop(invalid-only) gle=%lu", GetLastError());
    SetLastError(0);
    CHECK(!OpenInputDesktop(0, FALSE, 0x0000FC00u) && GetLastError() == ERROR_ACCESS_DENIED,
          "OpenInputDesktop(invalid-only) gle=%lu", GetLastError());
    SetLastError(0);
    CHECK(!CreateDesktopA("w1342_desk_inv", NULL, NULL, 0, 0x0000FC00u, NULL) && GetLastError() == ERROR_NOT_ENOUGH_MEMORY,
          "CreateDesktop(invalid-only) gle=%lu", GetLastError());

    SetLastError(0);
    CHECK(!OpenDesktopA("Default", 0, FALSE, DESKTOP_READOBJECTS | 0x0000FC00u) && GetLastError() == ERROR_ACCESS_DENIED,
          "OpenDesktop(valid|invalid) gle=%lu", GetLastError());

    HDESK d = OpenDesktopA("Default", 0, FALSE, DESKTOP_READOBJECTS);
    CHECK(d != NULL, "OpenDesktop(DESKTOP_READOBJECTS) gle=%lu", GetLastError());
    if (d && pNtQueryObject) {
        OBJ_BASIC_INFO bi;
        memset(&bi, 0, sizeof bi);
        CHECK(pNtQueryObject(d, 0, &bi, sizeof bi, NULL) == 0 && (bi.GrantedAccess & 0x0000FC00u) == 0,
              "GrantedAccess leaked invalid bits: %#lx", bi.GrantedAccess);
        HANDLE dup = NULL;
        SetLastError(0);
        CHECK(!DuplicateHandle(GetCurrentProcess(), d, GetCurrentProcess(), &dup, ACCESS_SYSTEM_SECURITY, FALSE, 0) &&
              GetLastError() == ERROR_PRIVILEGE_NOT_HELD, "DupHandle(ACCESS_SYSTEM_SECURITY) gle=%lu", GetLastError());
        /* P4-S2: GetUserObjectInformationW/A & GetUserObjectSecurity probes */
        DWORD need = 0, si = 1;
        WCHAR wbuf[64];
        SetLastError(0);
        CHECK(!GetUserObjectInformationW(d, UOI_NAME, g_bad, 64, &need) && GetLastError() == ERROR_NOACCESS,
              "GetUOI_W(bad buf) gle=%lu", GetLastError());
        SetLastError(0);
        CHECK(!GetUserObjectInformationW(d, UOI_NAME, wbuf, sizeof wbuf, (DWORD *)g_bad) && GetLastError() == ERROR_NOACCESS,
              "GetUOI_W(bad need) gle=%lu", GetLastError());
        SetLastError(0);
        CHECK(!GetUserObjectInformationA(d, UOI_NAME, g_bad, 64, &need) && GetLastError() == ERROR_NOACCESS,
              "GetUOI_A(bad buf) gle=%lu", GetLastError());
        SetLastError(0);
        CHECK(!GetUserObjectSecurity(d, (PSECURITY_INFORMATION)g_bad, wbuf, sizeof wbuf, &need) && GetLastError() == ERROR_NOACCESS,
              "GetUOS(bad si) gle=%lu", GetLastError());
        SetLastError(0);
        CHECK(!GetUserObjectSecurity(d, &si, g_bad, 64, &need) && GetLastError() == ERROR_NOACCESS,
              "GetUOS(bad sd) gle=%lu", GetLastError());
        CloseDesktop(d);
    }

    /* P4-S2: SendInput bad pointer & overflow */
    SetLastError(0);
    CHECK(SendInput(1, (INPUT *)g_bad, sizeof(INPUT)) == 0 && GetLastError() == ERROR_NOACCESS,
          "SendInput(1, bad) gle=%lu", GetLastError());
    SetLastError(0);
    CHECK(SendInput(0x40000000u, (INPUT *)g_bad, sizeof(INPUT)) == 0 && GetLastError() == ERROR_NOACCESS,
          "SendInput(huge, bad) gle=%lu", GetLastError());

    /* P4-S2: cursoricon probes */
    SetLastError(0);
    CHECK(!CreateIconIndirect((PICONINFO)g_bad) && GetLastError() == ERROR_NOACCESS,
          "CreateIconIndirect(bad) gle=%lu", GetLastError());
    HICON hi = LoadIconA(NULL, IDI_APPLICATION);
    CHECK(hi != NULL, "LoadIcon");
    if (hi) {
        SetLastError(0);
        CHECK(!GetIconInfo(hi, (PICONINFO)g_bad) && GetLastError() == ERROR_NOACCESS,
              "GetIconInfo(bad) gle=%lu", GetLastError());
        GetCursorFrameInfo_t pGCFI = (GetCursorFrameInfo_t)GetProcAddress(GetModuleHandleA("user32.dll"), "GetCursorFrameInfo");
        if (pGCFI) {
            DWORD steps = 0;
            SetLastError(0);
            CHECK(!pGCFI(hi, NULL, 0, (DWORD *)g_bad, &steps) && GetLastError() == ERROR_NOACCESS,
                  "GetCursorFrameInfo(bad rate) gle=%lu", GetLastError());
        }
    }
}

static void test_richedit_probes(void)
{
    HMODULE re = LoadLibraryA("msftedit.dll");
    CHECK(re != NULL, "LoadLibrary msftedit.dll");
    if (!re) return;
    HWND hw = CreateWindowExW(0, L"RichEdit50W", L"hello world", WS_OVERLAPPEDWINDOW | ES_MULTILINE, 0, 0, 200, 100, NULL, NULL, NULL, NULL);
    CHECK(hw != NULL, "CreateWindow RichEdit50W");
    if (!hw) return;

    SendMessageW(hw, EM_SETSEL, 0, 5);
    SendMessageW(hw, EM_GETSEL, (WPARAM)g_bad, (LPARAM)g_bad);
    SendMessageW(hw, EM_EXGETSEL, 0, (LPARAM)g_bad);
    SendMessageW(hw, EM_EXSETSEL, 0, (LPARAM)g_bad);
    CHECK(SendMessageW(hw, EM_GETSELTEXT, 0, (LPARAM)g_bad) == 0, "EM_GETSELTEXT(bad)");
    CHECK(SendMessageW(hw, EM_GETTEXTRANGE, 0, (LPARAM)g_bad) == 0, "EM_GETTEXTRANGE(bad)");
    CHECK(SendMessageW(hw, EM_GETCHARFORMAT, SCF_SELECTION, (LPARAM)g_bad) == 0, "EM_GETCHARFORMAT(bad)");
    CHECK(SendMessageW(hw, EM_SETCHARFORMAT, SCF_SELECTION, (LPARAM)g_bad) == 0, "EM_SETCHARFORMAT(bad)");
    CHECK(SendMessageW(hw, EM_GETPARAFORMAT, 0, (LPARAM)g_bad) == 0, "EM_GETPARAFORMAT(bad)");
    CHECK(SendMessageW(hw, EM_SETPARAFORMAT, 0, (LPARAM)g_bad) == 0, "EM_SETPARAFORMAT(bad)");
    CHECK(SendMessageW(hw, EM_GETTEXTEX, (WPARAM)g_bad, (LPARAM)g_bad) == 0, "EM_GETTEXTEX(bad)");
    CHECK(SendMessageW(hw, EM_GETTEXTLENGTHEX, (WPARAM)g_bad, 0) == (LRESULT)E_INVALIDARG, "EM_GETTEXTLENGTHEX(bad)");
    CHECK(SendMessageW(hw, EM_SETTEXTEX, (WPARAM)g_bad, (LPARAM)g_bad) == 0, "EM_SETTEXTEX(bad)");
    CHECK(SendMessageW(hw, EM_GETLINE, 0, (LPARAM)g_bad) == 0, "EM_GETLINE(bad)");
    CHECK(SendMessageW(hw, EM_FINDTEXTW, 1 /* FR_DOWN */, (LPARAM)g_bad) == -1, "EM_FINDTEXTW(bad)");
    SendMessageW(hw, EM_REPLACESEL, 0, (LPARAM)g_bad);
    DestroyWindow(hw);
}

static void test_d2d1_and_dwrite(void)
{
    HMODULE d2 = LoadLibraryA("d2d1.dll");
    CHECK(d2 != NULL, "LoadLibrary d2d1.dll");
    if (d2) {
        D2D1IsMatInv_t pIsInv = (D2D1IsMatInv_t)GetProcAddress(d2, "D2D1IsMatrixInvertible");
        D2D1InvMat_t pInv = (D2D1InvMat_t)GetProcAddress(d2, "D2D1InvertMatrix");
        D2D1MaxScale_t pMaxScale = (D2D1MaxScale_t)GetProcAddress(d2, "D2D1ComputeMaximumScaleFactor");
        D2D1Vec3Len_t pVec3 = (D2D1Vec3Len_t)GetProcAddress(d2, "D2D1Vec3Length");
        D2D1CreateFactory_t pCreate = (D2D1CreateFactory_t)GetProcAddress(d2, "D2D1CreateFactory");
        CHECK(pIsInv && pInv && pMaxScale && pVec3 && pCreate, "d2d1 exports");
        if (pIsInv && pInv && pMaxScale && pVec3) {
            D2D_MAT32 m = { 3.f, 0.f, 0.f, 4.f, 1.f, 2.f };
            D2D_MAT32 sing = { 1.f, 2.f, 2.f, 4.f, 0.f, 0.f };
            CHECK(pIsInv(&m) && !pIsInv(&sing) && !pIsInv(NULL), "D2D1IsMatrixInvertible");
            float ms = pMaxScale(&m);
            CHECK(fabsf(ms - 4.f) < 1e-4f, "D2D1ComputeMaximumScaleFactor=%f", ms);
            CHECK(pMaxScale(NULL) == 0.f, "D2D1ComputeMaximumScaleFactor(NULL)");
            CHECK(fabsf(pVec3(3.f, 4.f, 12.f) - 13.f) < 1e-4f, "D2D1Vec3Length");
            CHECK(pInv(&m) && fabsf(m._11 - (1.f / 3.f)) < 1e-5f && fabsf(m._22 - 0.25f) < 1e-5f, "D2D1InvertMatrix");
        }
        if (pCreate) {
            void *fac = NULL;
            HRESULT hr = pCreate(0, &IID_ID2D1Factory_, NULL, &fac);
            CHECK(SUCCEEDED(hr) && fac, "D2D1CreateFactory hr=%#lx", hr);
            if (fac) {
                /* ID2D1Factory::CreateRectangleGeometry is slot 5, ID2D1Resource::GetFactory is slot 3 */
                typedef HRESULT (WINAPI *crect_t)(void *, const float *, void **);
                typedef void (WINAPI *getfac_t)(void *, void **);
                typedef ULONG (WINAPI *rel_t)(void *);
                void *rg = NULL;
                float rc[4] = { 0.f, 0.f, 10.f, 10.f };
                hr = ((crect_t)(*(void ***)fac)[5])(fac, rc, &rg);
                CHECK(SUCCEEDED(hr) && rg, "CreateRectangleGeometry hr=%#lx", hr);
                if (rg) {
                    /* P4-S4: GetFactory(NULL) and GetFactory(bad) must not crash */
                    ((getfac_t)(*(void ***)rg)[3])(rg, NULL);
                    ((getfac_t)(*(void ***)rg)[3])(rg, (void **)g_bad);
                    void *f2 = NULL;
                    ((getfac_t)(*(void ***)rg)[3])(rg, &f2);
                    CHECK(f2 == fac, "GetFactory valid");
                    if (f2) ((rel_t)(*(void ***)f2)[2])(f2);
                    ((rel_t)(*(void ***)rg)[2])(rg);
                }
                ((rel_t)(*(void ***)fac)[2])(fac);
            }
        }
    }

    HMODULE dw = LoadLibraryA("dwrite.dll");
    if (dw) {
        typedef HRESULT (WINAPI *dwc_t)(UINT32, const GUID *, void **);
        dwc_t pDwc = (dwc_t)GetProcAddress(dw, "DWriteCreateFactory");
        void *df = NULL;
        if (pDwc && SUCCEEDED(pDwc(0, &IID_IDWriteFactory_, &df)) && df) {
            /* IDWriteFactory::CreateFontFileReference is slot 7 */
            typedef HRESULT (WINAPI *cffr_t)(void *, const WCHAR *, const void *, void **);
            typedef HRESULT (WINAPI *gref_t)(void *, const void **, UINT32 *);
            typedef HRESULT (WINAPI *gldr_t)(void *, void **);
            typedef HRESULT (WINAPI *csfk_t)(void *, const void *, UINT32, void **);
            typedef ULONG (WINAPI *rel_t)(void *);
            WCHAR sysdir[MAX_PATH], fontp[MAX_PATH];
            GetWindowsDirectoryW(sysdir, MAX_PATH);
            swprintf(fontp, MAX_PATH, L"%ls\\Fonts\\arial.ttf", sysdir);
            void *ff = NULL;
            if (SUCCEEDED(((cffr_t)(*(void ***)df)[7])(df, fontp, NULL, &ff)) && ff) {
                const void *key = NULL; UINT32 ksz = 0;
                void *ldr = NULL;
                if (SUCCEEDED(((gref_t)(*(void ***)ff)[3])(ff, &key, &ksz)) &&
                    SUCCEEDED(((gldr_t)(*(void ***)ff)[4])(ff, &ldr)) && ldr) {
                    /* P4-S4: CreateStreamFromKey with bad out pointer */
                    HRESULT hr = ((csfk_t)(*(void ***)ldr)[3])(ldr, key, ksz, (void **)g_bad);
                    CHECK(hr == E_INVALIDARG, "DWrite CreateStreamFromKey(bad) hr=%#lx", hr);
                    ((rel_t)(*(void ***)ldr)[2])(ldr);
                }
                ((rel_t)(*(void ***)ff)[2])(ff);
            }
            ((rel_t)(*(void ***)df)[2])(df);
        }
    }
}

static DWORD WINAPI imm_mta_thread(void *arg)
{
    (void)arg;
    CHECK(ImmDisableIME(GetCurrentThreadId()), "ImmDisableIME");
    HWND hw = CreateWindowExA(0, "STATIC", "w1342_imm", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 0, 0, 80, 80, NULL, NULL, NULL, NULL);
    CHECK(hw != NULL, "imm test window");
    if (hw) {
        SetFocus(hw);
        DestroyWindow(hw);
    }
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(hr == S_OK, "CoInitializeEx(MTA) after ImmDisableIME+focus hr=%#lx", hr);
    if (SUCCEEDED(hr)) CoUninitialize();
    return 0;
}

static void test_imm_com_apartment(void)
{
    HANDLE th = CreateThread(NULL, 0, imm_mta_thread, NULL, 0, NULL);
    CHECK(th != NULL, "CreateThread imm_mta");
    if (th) {
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
    }
}

static void test_display_adapter_arrival_guid(void)
{
    UINT32 np = 0, nm = 0;
    if (GetDisplayConfigBufferSizes(QDC_ONLY_ACTIVE_PATHS, &np, &nm) != ERROR_SUCCESS || !np) return;
    DISPLAYCONFIG_PATH_INFO pi[8];
    DISPLAYCONFIG_MODE_INFO mi[16];
    if (np > 8) np = 8;
    if (nm > 16) nm = 16;
    if (QueryDisplayConfig(QDC_ONLY_ACTIVE_PATHS, &np, pi, &nm, mi, NULL) != ERROR_SUCCESS || !np) return;

    DISPLAYCONFIG_ADAPTER_NAME an;
    memset(&an, 0, sizeof an);
    an.header.type = DISPLAYCONFIG_DEVICE_INFO_GET_ADAPTER_NAME;
    an.header.size = sizeof an;
    an.header.adapterId = pi[0].sourceInfo.adapterId;
    CHECK(DisplayConfigGetDeviceInfo(&an.header) == ERROR_SUCCESS, "DisplayConfigGetDeviceInfo(GET_ADAPTER_NAME)");
    const WCHAR *tail = wcsrchr(an.adapterDevicePath, L'#');
    CHECK(tail && !_wcsicmp(tail, L"#{1ca05180-a699-450a-9a0c-de4fbe3ddd89}"),
          "GET_ADAPTER_NAME expected GUID_DISPLAY_DEVICE_ARRIVAL, got %ls", an.adapterDevicePath);

    struct { const WCHAR *pDeviceName; UINT hAdapter; LUID AdapterLuid; } open_arg = { an.adapterDevicePath, 0, { 0, 0 } };
    LONG (WINAPI *pOpen)(void *) = (LONG (WINAPI *)(void *))GetProcAddress(LoadLibraryA("gdi32.dll"), "D3DKMTOpenAdapterFromDeviceName");
    LONG (WINAPI *pClose)(void *) = (LONG (WINAPI *)(void *))GetProcAddress(GetModuleHandleA("gdi32.dll"), "D3DKMTCloseAdapter");
    CHECK(pOpen && pOpen(&open_arg) == 0 && open_arg.hAdapter != 0, "D3DKMTOpenAdapterFromDeviceName(%ls)", an.adapterDevicePath);
    if (pClose && open_arg.hAdapter) {
        struct { UINT hAdapter; } ca = { open_arg.hAdapter };
        pClose(&ca);
    }
}

static void test_dce_beginpaint_resize(void)
{
    HWND hw = CreateWindowExA(0, "STATIC", "w1342_dce", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 10, 10, 100, 100, NULL, NULL, NULL, NULL);
    CHECK(hw != NULL, "dce window");
    if (!hw) return;

    /* Explicit partial rect larger than current client: clip must stay (0,0)-(150,150) after resize to 200x200 (dce.c:417) */
    RedrawWindow(hw, NULL, NULL, RDW_VALIDATE | RDW_NOFRAME | RDW_NOERASE);
    RECT r = { 0, 0, 150, 150 }, clip, cl;
    RedrawWindow(hw, &r, NULL, RDW_INVALIDATE | RDW_NOFRAME | RDW_NOERASE);
    PAINTSTRUCT ps;
    HDC hdc = BeginPaint(hw, &ps);
    GetClipBox(hdc, &clip);
    GetClientRect(hw, &cl);
    CHECK(EqualRect(&clip, &cl), "dce pre-resize clip=(%ld,%ld,%ld,%ld) cl=(%ld,%ld,%ld,%ld)",
          clip.left, clip.top, clip.right, clip.bottom, cl.left, cl.top, cl.right, cl.bottom);
    SetWindowPos(hw, NULL, 0, 0, 200, 200, SWP_NOZORDER | SWP_NOMOVE | SWP_NOACTIVATE);
    GetClipBox(hdc, &clip);
    CHECK(clip.left == 0 && clip.top == 0 && clip.right == 150 && clip.bottom == 150,
          "dce.c:417 post-resize clip=(%ld,%ld,%ld,%ld) expected (0,0,150,150)",
          clip.left, clip.top, clip.right, clip.bottom);
    EndPaint(hw, &ps);

    /* Full-client NULL invalidation: clip must expand to full new client rect after resize (dce.c:428) */
    SetWindowPos(hw, NULL, 0, 0, 100, 100, SWP_NOZORDER | SWP_NOMOVE | SWP_NOACTIVATE);
    RedrawWindow(hw, NULL, NULL, RDW_INVALIDATE | RDW_NOFRAME | RDW_NOERASE);
    hdc = BeginPaint(hw, &ps);
    SetWindowPos(hw, NULL, 0, 0, 200, 200, SWP_NOZORDER | SWP_NOMOVE | SWP_NOACTIVATE);
    GetClipBox(hdc, &clip);
    GetClientRect(hw, &cl);
    CHECK(EqualRect(&clip, &cl) && cl.right > 150 && cl.bottom > 150,
          "dce.c:428 full post-resize clip=(%ld,%ld,%ld,%ld) cl=(%ld,%ld,%ld,%ld)",
          clip.left, clip.top, clip.right, clip.bottom, cl.left, cl.top, cl.right, cl.bottom);
    EndPaint(hw, &ps);

    /* Review #4a: oversized InvalidateRect + ValidateRect(client) must clear needs_paint (zero spurious WM_PAINT) */
    SetWindowPos(hw, NULL, 0, 0, 100, 100, SWP_NOZORDER | SWP_NOMOVE | SWP_NOACTIVATE);
    RedrawWindow(hw, NULL, NULL, RDW_VALIDATE | RDW_NOFRAME | RDW_NOERASE);
    RECT big = { 0, 0, 150, 150 };
    GetClientRect(hw, &cl);
    InvalidateRect(hw, &big, FALSE);
    ValidateRect(hw, &cl);
    MSG msg;
    CHECK(!PeekMessageA(&msg, hw, WM_PAINT, WM_PAINT, PM_NOREMOVE), "spurious WM_PAINT after ValidateRect(client)");
    CHECK(!GetUpdateRect(hw, &r, FALSE), "GetUpdateRect non-empty after ValidateRect(client)");

    /* Review #4b: shrinking dirty window past dirty rect must never yield inverted rcPaint */
    HWND pop = CreateWindowExA(0, "STATIC", "w1342_shrink", WS_POPUP | WS_VISIBLE, 10, 10, 200, 200, NULL, NULL, NULL, NULL);
    CHECK(pop != NULL, "shrink popup window");
    if (pop) {
        RedrawWindow(pop, NULL, NULL, RDW_VALIDATE | RDW_NOFRAME | RDW_NOERASE);
        RECT tail = { 120, 120, 180, 180 };
        InvalidateRect(pop, &tail, FALSE);
        SetWindowPos(pop, NULL, 0, 0, 60, 60, SWP_NOZORDER | SWP_NOMOVE | SWP_NOACTIVATE | SWP_NOREDRAW);
        hdc = BeginPaint(pop, &ps);
        CHECK(ps.rcPaint.left <= ps.rcPaint.right && ps.rcPaint.top <= ps.rcPaint.bottom && IsRectEmpty(&ps.rcPaint),
              "shrunk dirty window rcPaint=(%ld,%ld,%ld,%ld) expected empty",
              ps.rcPaint.left, ps.rcPaint.top, ps.rcPaint.right, ps.rcPaint.bottom);
        EndPaint(pop, &ps);
        DestroyWindow(pop);
    }

    DestroyWindow(hw);
}

static void test_combo_dropped_rect(void)
{
    HWND parent = CreateWindowExA(0, "STATIC", "w1342_cb_p", WS_OVERLAPPEDWINDOW, 0, 0, 300, 300, NULL, NULL, NULL, NULL);
    HWND cb = CreateWindowExA(0, "COMBOBOX", NULL, WS_CHILD | WS_VISIBLE | CBS_DROPDOWN, 0, 0, 100, 100, parent, NULL, NULL, NULL);
    CHECK(parent && cb, "combo create");
    if (!parent || !cb) return;

    RECT dr = {};
    CHECK(SendMessageA(cb, CB_GETDROPPEDCONTROLRECT, 0, (LPARAM)&dr) == TRUE, "CB_GETDROPPEDCONTROLRECT init");
    int h0 = dr.bottom - dr.top;
    int fh0 = (int)SendMessageA(cb, CB_GETITEMHEIGHT, (WPARAM)-1, 0);
    CHECK(h0 == 100, "combo init dropped_h=%d expected 100", h0);

    HFONT big = CreateFontA(-32, 0, 0, 0, FW_NORMAL, 0, 0, 0, ANSI_CHARSET, 0, 0, 0, 0, "Arial");
    CHECK(big != NULL, "CreateFont");
    SendMessageA(cb, WM_SETFONT, (WPARAM)big, FALSE);
    int fh1 = (int)SendMessageA(cb, CB_GETITEMHEIGHT, (WPARAM)-1, 0);
    CHECK(SendMessageA(cb, CB_GETDROPPEDCONTROLRECT, 0, (LPARAM)&dr) == TRUE, "CB_GETDROPPEDCONTROLRECT after WM_SETFONT");
    int h1 = dr.bottom - dr.top;
    CHECK(h1 == h0 + (fh1 - fh0), "combo after WM_SETFONT h=%d expected %d (fh %d->%d)", h1, h0 + (fh1 - fh0), fh0, fh1);

    CHECK(SendMessageA(cb, CB_SETITEMHEIGHT, (WPARAM)-1, 44) == 0, "CB_SETITEMHEIGHT(-1, 44)");
    CHECK(SendMessageA(cb, CB_GETDROPPEDCONTROLRECT, 0, (LPARAM)&dr) == TRUE, "CB_GETDROPPEDCONTROLRECT after SETITEMHEIGHT");
    int h2 = dr.bottom - dr.top;
    CHECK(h2 == h1 + (44 - fh1), "combo after SETITEMHEIGHT h=%d expected %d", h2, h1 + (44 - fh1));

    CHECK(SendMessageA(cb, CB_GETDROPPEDCONTROLRECT, 0, (LPARAM)g_bad) == CB_ERR, "CB_GETDROPPEDCONTROLRECT(bad)");

    DestroyWindow(parent);
    if (big) DeleteObject(big);
}

int main(void)
{
    g_bad = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(g_bad != NULL, "VirtualAlloc PAGE_NOACCESS");
    if (!g_bad) return 1;

    test_display_affinity();
    test_winstation_and_probes();
    test_richedit_probes();
    test_d2d1_and_dwrite();
    test_imm_com_apartment();
    test_display_adapter_arrival_guid();
    test_dce_beginpaint_resize();
    test_combo_dropped_rect();

    VirtualFree(g_bad, 0, MEM_RELEASE);
    if (g_fail) {
        fprintf(stderr, "WAVE_1342_UI_PASS4_COMBO_DCE FAIL (%d)\n", g_fail);
        return 1;
    }
    printf("WAVE_1342_UI_PASS4_COMBO_DCE OK\n");
    return 0;
}
