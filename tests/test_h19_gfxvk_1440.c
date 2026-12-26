/*
 * Regression tests for Bug Hunt 19 Slice 2 P1/P2 Wayland/D3DKMT/CursorIcon/Vulkan32/StdCtrls/Input:
 *   H19B-1 (src/wayland.cpp): add_output / xdg_output_mgr NULL xo guard before zxdg_output_v1_add_listener
 *   H19B-2 (src/d3dkmt.cpp): kmt_create_allocation_impl & D3DKMTEscape fallible alloc + tt_peek_copy
 *   H19B-4 (src/cursoricon.cpp): mono_icon i386 w*xor_bpp overflow + fallible pixel buffers
 *   H19B-7 (gen/gen_vulkan32.py, src/vulkan32.h): vkGetDeviceFaultInfoEXT vk32_in_out + snapshot pAddressInfos + nothrow maps
 *   SIB-H16A-VK32OUT (src/vulkan32.h): vk32_conv_out fault-safe writes (no AV/arena leak on RO flip)
 *   H19B-8 / H19D-11 (src/stdctrls.cpp): button_paint & edit_paint UnwindUndo SaveDC/RestoreDC on SEH unwind
 *   H19B-12 (src/dinput.cpp, src/user32_events.cpp): SetDataFormat/GetDeviceState >1MiB/>65536 + fallible allocs + post_activation nothrow
 */
#define _WIN32_WINNT 0x0A00
#define DIRECTINPUT_VERSION 0x0800
#define COBJMACROS
#define INITGUID
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <setjmp.h>
#include "vk_common.h"
#include <initguid.h>
#include <dinput.h>

static int g_fails = 0;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        DWORD e_ = GetLastError(); \
        fprintf(stderr, "FAIL [%s:%d]: ", __func__, __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, " (gle=%lu)\n", (unsigned long)e_); \
        fflush(stderr); \
        g_fails++; \
    } \
} while (0)

/* ---- VEH helper ---- */
static jmp_buf g_jb;
static volatile LONG g_veh_armed = 0;
static volatile DWORD g_veh_code = 0;
static volatile DWORD g_veh_want = 0;
static DWORD g_main_tid = 0;

static LONG CALLBACK veh_handler(EXCEPTION_POINTERS *ep)
{
    if (GetCurrentThreadId() != g_main_tid || !g_veh_armed)
        return EXCEPTION_CONTINUE_SEARCH;
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (g_veh_want && code != g_veh_want)
        return EXCEPTION_CONTINUE_SEARCH;
    g_veh_armed = 0;
    g_veh_code = code;
    longjmp(g_jb, 1);
}

/* =========================================================================
 * 1. H19B-4: cursoricon.cpp mono_icon i386 w * xor_bpp overflow & fallible pixel allocs
 * ========================================================================= */
static void test_cursoricon_h19b4(void)
{
    /* 2 pages for xor_buf (page 0 RW, page 1 NOACCESS), plus a 34 MiB readable and_buf so on i386
     * w=0x10000001, h=1, bpp=32 passes tt_mem_readable(and_buf, abytes=32MiB+2) and hits w*32 overflow! */
    BYTE *mem = (BYTE *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    BYTE *and_big = (BYTE *)VirtualAlloc(NULL, 34u * 1024u * 1024u, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(mem != NULL && and_big != NULL, "VirtualAlloc failed");
    if (!mem || !and_big) { if (mem) VirtualFree(mem, 0, MEM_RELEASE); if (and_big) VirtualFree(and_big, 0, MEM_RELEASE); return; }
    DWORD oldp = 0;
    CHECK(VirtualProtect(mem + 4096, 4096, PAGE_NOACCESS, &oldp), "VirtualProtect guard page failed");
    memset(mem, 0xAA, 4096);

    /* On i386: w=0x10000001, h=1, bpp=32 -> (size_t)w * 32 wraps to 32 (xstride=4),
     * while checked_mul(w, h) and checked_mul(px, 4) = 0x40000004 did not overflow!
     * Without checked_mul(w, xor_bpp), mono_icon passes tt_mem_readable(xor_bits, 4) and OOB-reads/crashes. */
    g_veh_want = EXCEPTION_ACCESS_VIOLATION;
    g_veh_code = 0;
    int av = 0;
    HICON h1 = NULL;
    if (!setjmp(g_jb)) {
        g_veh_armed = 1;
        SetLastError(0);
        h1 = CreateIcon(NULL, 0x10000001, 1, 1, 32, and_big, mem + 4092);
        g_veh_armed = 0;
    } else {
        av = 1;
    }
    CHECK(!av, "H19B-4 CreateIcon(0x10000001x1x32) caused AV");
    CHECK(h1 == NULL, "H19B-4 CreateIcon(0x10000001x1x32) unexpectedly succeeded");
    if (!av) {
        DWORD le = GetLastError();
#if !defined(_WIN64)
        CHECK(le == ERROR_INVALID_PARAMETER, "H19B-4 i386 CreateIcon(0x10000001x1x32) gle=%lu expected ERROR_INVALID_PARAMETER", (unsigned long)le);
#else
        CHECK(le == ERROR_INVALID_PARAMETER || le == ERROR_NOACCESS || le == ERROR_NOT_ENOUGH_MEMORY,
              "H19B-4 CreateIcon(0x10000001x1x32) bad gle=%lu", (unsigned long)le);
#endif
    }
    if (h1) DestroyIcon(h1);

    /* w=0x15555556, h=1, bpp=24 -> (size_t)w * 24 wraps on i386 */
    av = 0;
    HICON h2 = NULL;
    if (!setjmp(g_jb)) {
        g_veh_armed = 1;
        SetLastError(0);
        h2 = CreateIcon(NULL, 0x15555556, 1, 1, 24, and_big, mem + 4092);
        g_veh_armed = 0;
    } else {
        av = 1;
    }
    CHECK(!av, "H19B-4 CreateIcon(0x15555556x1x24) caused AV");
    CHECK(h2 == NULL, "H19B-4 CreateIcon(0x15555556x1x24) unexpectedly succeeded");
    if (h2) DestroyIcon(h2);

    /* w=0x08000000, h=1, bpp=32 -> (size_t)w * 32 wraps to 0 on i386! */
    av = 0;
    HICON h3 = NULL;
    if (!setjmp(g_jb)) {
        g_veh_armed = 1;
        SetLastError(0);
        h3 = CreateIcon(NULL, 0x08000000, 1, 1, 32, and_big, mem + 4092);
        g_veh_armed = 0;
    } else {
        av = 1;
    }
    CHECK(!av, "H19B-4 CreateIcon(0x08000000x1x32) caused AV");
    CHECK(h3 == NULL, "H19B-4 CreateIcon(0x08000000x1x32) unexpectedly succeeded");
    if (h3) DestroyIcon(h3);

    /* Normal valid 16x16 32bpp icon & 16x16 mono cursor must still work */
    BYTE and16[16 * 2];
    BYTE xor32[16 * 16 * 4];
    memset(and16, 0, sizeof and16);
    memset(xor32, 0xFF, sizeof xor32);
    HICON ok_ico = CreateIcon(NULL, 16, 16, 1, 32, and16, xor32);
    CHECK(ok_ico != NULL, "valid 16x16 32bpp CreateIcon failed");
    if (ok_ico) {
        ICONINFO ii;
        memset(&ii, 0, sizeof ii);
        CHECK(GetIconInfo(ok_ico, &ii) && ii.fIcon && ii.hbmMask && ii.hbmColor, "GetIconInfo(color) failed");
        if (ii.hbmMask) DeleteObject(ii.hbmMask);
        if (ii.hbmColor) DeleteObject(ii.hbmColor);
        HICON cp = CopyIcon(ok_ico);
        CHECK(cp != NULL, "CopyIcon failed");
        if (cp) DestroyIcon(cp);
        DestroyIcon(ok_ico);
    }
    HCURSOR ok_cur = CreateCursor(NULL, 2, 3, 16, 16, and16, and16);
    CHECK(ok_cur != NULL, "valid 16x16 CreateCursor failed");
    if (ok_cur) {
        ICONINFO ii;
        memset(&ii, 0, sizeof ii);
        CHECK(GetIconInfo(ok_cur, &ii) && !ii.fIcon && ii.hbmMask && !ii.hbmColor && ii.xHotspot == 2 && ii.yHotspot == 3,
              "GetIconInfo(mono) failed");
        if (ii.hbmMask) DeleteObject(ii.hbmMask);
        DestroyCursor(ok_cur);
    }

    VirtualFree(and_big, 0, MEM_RELEASE);
    VirtualFree(mem, 0, MEM_RELEASE);
}

/* =========================================================================
 * 2. H19B-8 / H19D-11: stdctrls.cpp button_paint & edit_paint SaveDC SEH unwind
 * ========================================================================= */
#define SEH_TEST_CODE 0xE0001440u
static int g_throw_ctlcolor = 0;
static int g_throw_drawitem = 0;
static int g_push_extra_savedc = 0;

static LRESULT CALLBACK stdctrls_parent_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if ((m == WM_CTLCOLORBTN || m == WM_CTLCOLORSTATIC || m == WM_CTLCOLOREDIT) && g_throw_ctlcolor) {
        if (g_push_extra_savedc) SaveDC((HDC)w);
        RaiseException(SEH_TEST_CODE, 0, 0, NULL);
    }
    if (m == WM_DRAWITEM && g_throw_drawitem) {
        DRAWITEMSTRUCT *di = (DRAWITEMSTRUCT *)l;
        if (g_push_extra_savedc && di) SaveDC(di->hDC);
        RaiseException(SEH_TEST_CODE, 0, 0, NULL);
    }
    return DefWindowProcW(h, m, w, l);
}

static void test_stdctrls_seh_dc(void)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = stdctrls_parent_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H19B8_Parent";
    RegisterClassW(&wc);

    HWND par = CreateWindowExW(0, L"H19B8_Parent", L"P", WS_OVERLAPPEDWINDOW,
                               0, 0, 300, 300, NULL, NULL, wc.hInstance, NULL);
    CHECK(par != NULL, "CreateWindow parent failed");
    if (!par) return;

    HWND btn_chk = CreateWindowExW(0, L"BUTTON", L"Check", WS_CHILD | WS_VISIBLE | BS_AUTOCHECKBOX,
                                   10, 10, 40, 20, par, (HMENU)101, wc.hInstance, NULL);
    HWND btn_od = CreateWindowExW(0, L"BUTTON", L"OD", WS_CHILD | WS_VISIBLE | BS_OWNERDRAW,
                                  10, 40, 40, 20, par, (HMENU)102, wc.hInstance, NULL);
    HWND edt = CreateWindowExW(0, L"EDIT", L"Hello", WS_CHILD | WS_VISIBLE,
                               10, 70, 80, 20, par, (HMENU)103, wc.hInstance, NULL);
    CHECK(btn_chk && btn_od && edt, "child control creation failed");

    HDC hdc = CreateCompatibleDC(NULL);
    HBITMAP bm = CreateCompatibleBitmap(hdc, 200, 200);
    HGDIOBJ oldbm = SelectObject(hdc, bm);
    CHECK(hdc && bm, "memory DC/bitmap creation failed");

    /* Establish known 200x200 clip region and verify initial SaveDC depth == 1 */
    HRGN rgn = CreateRectRgn(0, 0, 200, 200);
    SelectClipRgn(hdc, rgn);
    DeleteObject(rgn);
    RECT before = {0};
    GetClipBox(hdc, &before);
    CHECK(before.right == 200 && before.bottom == 200, "initial clip box=%ldx%ld", before.right, before.bottom);
    int d0 = SaveDC(hdc);
    RestoreDC(hdc, d0);
    CHECK(d0 == 1, "initial SaveDC depth=%d expected 1", d0);

    /* Case A: WM_PRINTCLIENT(hdc) on checkbox -> WM_CTLCOLORSTATIC throws SEH after pushing extra SaveDC */
    g_veh_want = SEH_TEST_CODE;
    g_veh_code = 0;
    g_throw_ctlcolor = 1;
    g_push_extra_savedc = 1;
    int caught = 0;
    if (!setjmp(g_jb)) {
        g_veh_armed = 1;
        SendMessageW(btn_chk, WM_PRINTCLIENT, (WPARAM)hdc, PRF_CLIENT);
        g_veh_armed = 0;
    } else {
        caught = 1;
    }
    g_throw_ctlcolor = 0;
    g_push_extra_savedc = 0;
    CHECK(caught == 1 && g_veh_code == SEH_TEST_CODE, "Case A SEH not caught (caught=%d code=%#lx)", caught, (unsigned long)g_veh_code);

    RECT afterA = {0};
    GetClipBox(hdc, &afterA);
    int dA = SaveDC(hdc);
    RestoreDC(hdc, dA);
    CHECK(afterA.left == 0 && afterA.top == 0 && afterA.right == 200 && afterA.bottom == 200,
          "H19B-8 Case A clip leaked on SEH unwind: got (%ld,%ld,%ld,%ld) want (0,0,200,200)",
          afterA.left, afterA.top, afterA.right, afterA.bottom);
    CHECK(dA == 1, "H19B-8 Case A SaveDC depth leaked on SEH unwind: got %d want 1", dA);

    /* Case B: WM_PAINT(wParam=hdc) on BS_OWNERDRAW -> WM_DRAWITEM throws SEH */
    g_veh_want = SEH_TEST_CODE;
    g_veh_code = 0;
    g_throw_drawitem = 1;
    g_push_extra_savedc = 1;
    caught = 0;
    if (!setjmp(g_jb)) {
        g_veh_armed = 1;
        SendMessageW(btn_od, WM_PAINT, (WPARAM)hdc, 0);
        g_veh_armed = 0;
    } else {
        caught = 1;
    }
    g_throw_drawitem = 0;
    g_push_extra_savedc = 0;
    CHECK(caught == 1 && g_veh_code == SEH_TEST_CODE, "Case B SEH not caught");

    RECT afterB = {0};
    GetClipBox(hdc, &afterB);
    int dB = SaveDC(hdc);
    RestoreDC(hdc, dB);
    CHECK(afterB.left == 0 && afterB.top == 0 && afterB.right == 200 && afterB.bottom == 200,
          "H19B-8 Case B clip leaked on SEH unwind: got (%ld,%ld,%ld,%ld) want (0,0,200,200)",
          afterB.left, afterB.top, afterB.right, afterB.bottom);
    CHECK(dB == 1, "H19B-8 Case B SaveDC depth leaked on SEH unwind: got %d want 1", dB);

    /* Case C: EDIT WM_PAINT -> WM_CTLCOLOREDIT throws SEH, verify clean unwind & subsequent paint works */
    g_veh_want = SEH_TEST_CODE;
    g_veh_code = 0;
    g_throw_ctlcolor = 1;
    caught = 0;
    InvalidateRect(edt, NULL, TRUE);
    if (!setjmp(g_jb)) {
        g_veh_armed = 1;
        SendMessageW(edt, WM_PAINT, 0, 0);
        g_veh_armed = 0;
    } else {
        caught = 1;
    }
    g_throw_ctlcolor = 0;
    CHECK(caught == 1 && g_veh_code == SEH_TEST_CODE, "Case C EDIT SEH not caught");
    InvalidateRect(edt, NULL, TRUE);
    SendMessageW(edt, WM_PAINT, 0, 0);

    /* Normal (non-throwing) WM_PRINTCLIENT must still preserve clip & SaveDC depth */
    SendMessageW(btn_chk, WM_PRINTCLIENT, (WPARAM)hdc, PRF_CLIENT);
    RECT afterN = {0};
    GetClipBox(hdc, &afterN);
    int dN = SaveDC(hdc);
    RestoreDC(hdc, dN);
    CHECK(afterN.right == 200 && afterN.bottom == 200 && dN == 1,
          "normal WM_PRINTCLIENT corrupted DC: clip=%ldx%ld depth=%d", afterN.right, afterN.bottom, dN);

    SelectObject(hdc, oldbm);
    DeleteObject(bm);
    DeleteDC(hdc);
    DestroyWindow(par);
}

/* =========================================================================
 * 3. H19B-12: dinput.cpp SetDataFormat >1 MiB / >65536 objs & GetDeviceState >1 MiB
 * ========================================================================= */
typedef HRESULT (WINAPI *pfn_DirectInput8Create)(HINSTANCE, DWORD, REFIID, LPVOID *, LPUNKNOWN);

static void test_dinput_h19b12(void)
{
    HMODULE mod = LoadLibraryA("dinput8.dll");
    CHECK(mod != NULL, "LoadLibrary(dinput8.dll) failed");
    if (!mod) return;
    pfn_DirectInput8Create pCreate = (pfn_DirectInput8Create)GetProcAddress(mod, "DirectInput8Create");
    CHECK(pCreate != NULL, "GetProcAddress(DirectInput8Create) failed");
    if (!pCreate) { FreeLibrary(mod); return; }

    IDirectInput8W *di = NULL;
    HRESULT hr = pCreate(GetModuleHandleW(NULL), DIRECTINPUT_VERSION, &IID_IDirectInput8W, (void **)&di, NULL);
    CHECK(SUCCEEDED(hr) && di != NULL, "DirectInput8Create hr=%#lx", (unsigned long)hr);
    if (!di) { FreeLibrary(mod); return; }

    IDirectInputDevice8W *dev = NULL;
    hr = IDirectInput8_CreateDevice(di, &GUID_SysKeyboard, &dev, NULL);
    CHECK(SUCCEEDED(hr) && dev != NULL, "CreateDevice(SysKeyboard) hr=%#lx", (unsigned long)hr);
    if (!dev) { IDirectInput8_Release(di); FreeLibrary(mod); return; }

    /* 3a. dwDataSize > 1 MiB (1 MiB + 4 KiB) must succeed in SetDataFormat AND GetDeviceState */
    const DWORD big_sz = 1024u * 1024u + 4096u;
    DIOBJECTDATAFORMAT odf1;
    memset(&odf1, 0, sizeof odf1);
    odf1.pguid = &GUID_Key;
    odf1.dwOfs = 0;
    odf1.dwType = DIDFT_BUTTON | DIDFT_ANYINSTANCE | DIDFT_OPTIONAL;
    odf1.dwFlags = 0;

    DIDATAFORMAT df;
    memset(&df, 0, sizeof df);
    df.dwSize = sizeof(DIDATAFORMAT);
    df.dwObjSize = sizeof(DIOBJECTDATAFORMAT);
    df.dwFlags = DIDF_RELAXIS;
    df.dwDataSize = big_sz;
    df.dwNumObjs = 1;
    df.rgodf = &odf1;

    hr = IDirectInputDevice8_SetDataFormat(dev, &df);
    CHECK(hr == DI_OK, "H19B-12 SetDataFormat(dwDataSize=1MiB+4KiB) failed hr=%#lx", (unsigned long)hr);

    hr = IDirectInputDevice8_SetCooperativeLevel(dev, NULL, DISCL_NONEXCLUSIVE | DISCL_BACKGROUND);
    CHECK(hr == DI_OK, "SetCooperativeLevel hr=%#lx", (unsigned long)hr);
    hr = IDirectInputDevice8_Acquire(dev);
    CHECK(hr == DI_OK, "Acquire hr=%#lx", (unsigned long)hr);

    BYTE *big_buf = (BYTE *)VirtualAlloc(NULL, big_sz, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(big_buf != NULL, "VirtualAlloc big_buf failed");
    if (big_buf) {
        memset(big_buf, 0x5A, big_sz);
        hr = IDirectInputDevice8_GetDeviceState(dev, big_sz, big_buf);
        CHECK(hr == DI_OK, "H19B-12 GetDeviceState(1MiB+4KiB) failed hr=%#lx", (unsigned long)hr);
        CHECK(big_buf[big_sz - 1] == 0, "GetDeviceState did not zero tail byte");
        VirtualFree(big_buf, 0, MEM_RELEASE);
    }
    IDirectInputDevice8_Unacquire(dev);

    /* 3b. dwNumObjs = 65537 (> old 65536 artificial cap) with optional DIDFT_POV entries:
     * exercises fallible unmatched_povs allocation AND verifies GetDeviceState fills 0xFFFFFFFF at POV offsets */
    const DWORD many = 65537u;
    DIOBJECTDATAFORMAT *odfs = (DIOBJECTDATAFORMAT *)calloc(many, sizeof(DIOBJECTDATAFORMAT));
    CHECK(odfs != NULL, "calloc 65537 odfs failed");
    if (odfs) {
        for (DWORD i = 0; i < many; i++) {
            odfs[i].pguid = NULL;
            odfs[i].dwOfs = (i & 63u) * 4u;
            odfs[i].dwType = DIDFT_POV | DIDFT_ANYINSTANCE | DIDFT_OPTIONAL;
            odfs[i].dwFlags = 0;
        }
        df.dwDataSize = 256u;
        df.dwNumObjs = many;
        df.rgodf = odfs;
        hr = IDirectInputDevice8_SetDataFormat(dev, &df);
        CHECK(hr == DI_OK, "H19B-12 SetDataFormat(dwNumObjs=65537 optional POVs) failed hr=%#lx", (unsigned long)hr);
        if (hr == DI_OK && IDirectInputDevice8_Acquire(dev) == DI_OK) {
            DWORD pstate[64];
            memset(pstate, 0, sizeof pstate);
            hr = IDirectInputDevice8_GetDeviceState(dev, sizeof pstate, pstate);
            CHECK(hr == DI_OK && pstate[0] == 0xFFFFFFFFu && pstate[63] == 0xFFFFFFFFu,
                  "H19B-12 GetDeviceState unmatched POVs failed hr=%#lx p[0]=%#lx p[63]=%#lx",
                  (unsigned long)hr, (unsigned long)pstate[0], (unsigned long)pstate[63]);
            IDirectInputDevice8_Unacquire(dev);
        }
        free(odfs);
    }

    /* 3c. Overflowing dwNumObjs with small rgodf must fail cleanly (E_POINTER / DIERR_INVALIDPARAM / E_OUTOFMEMORY), never abort */
    df.dwDataSize = 256u;
    df.dwNumObjs = 0x40000001u;
    df.rgodf = &odf1;
    hr = IDirectInputDevice8_SetDataFormat(dev, &df);
    CHECK(FAILED(hr), "H19B-12 SetDataFormat(dwNumObjs=0x40000001) unexpectedly succeeded");

#if !defined(_WIN64)
    /* 3d. i386 unallocatable dwDataSize (~4 GiB) must fail fallibly with E_OUTOFMEMORY, never abort */
    df.dwDataSize = 0xFFFFFFFCu;
    df.dwNumObjs = 1;
    df.rgodf = &odf1;
    hr = IDirectInputDevice8_SetDataFormat(dev, &df);
    CHECK(hr == E_OUTOFMEMORY, "H19B-12 i386 SetDataFormat(dwDataSize=0xFFFFFFFC) hr=%#lx expected E_OUTOFMEMORY", (unsigned long)hr);
#endif

    IDirectInputDevice8_Release(dev);
    IDirectInput8_Release(di);
    FreeLibrary(mod);
}

/* =========================================================================
 * 4. H19B-2: d3dkmt.cpp kmt_create_allocation_impl & D3DKMTEscape fallible alloc + tt_peek_copy
 * ========================================================================= */
typedef LONG NTSTATUS_;
#define KMT_ST_SUCCESS           ((NTSTATUS_)0x00000000)
#define KMT_ST_ACCESS_VIOLATION  ((NTSTATUS_)0xC0000005)
#define KMT_ST_INVALID_PARAMETER ((NTSTATUS_)0xC000000D)
#define KMT_ST_NO_MEMORY         ((NTSTATUS_)0xC0000017)

typedef NTSTATUS_ (WINAPI *kmt_fn)(void *);
typedef struct { DWORD LowPart; LONG HighPart; } KMT_LUID_;
typedef struct { UINT hAdapter; KMT_LUID_ AdapterLuid; ULONG NumOfSources; BOOL bPrecise; } KMT_ADAPTERINFO_;
typedef struct { ULONG NumAdapters; KMT_ADAPTERINFO_ *pAdapters; } KMT_ENUMADAPTERS2_;
typedef struct {
    union { UINT hAdapter; void *pAdapter; };
    UINT Flags; UINT hDevice;
    void *pCommandBuffer; UINT CommandBufferSize;
    void *pAllocationList; UINT AllocationListSize;
    void *pPatchLocationList; UINT PatchLocationListSize;
} KMT_CREATEDEVICE_;
typedef struct { UINT hDevice; } KMT_DESTROYDEVICE_;
typedef struct { UINT hAdapter; } KMT_CLOSEADAPTER_;
typedef struct {
    UINT hAllocation;
    const void *pSystemMem;
    void *pPrivateDriverData;
    UINT PrivateDriverDataSize;
    UINT VidPnSourceId;
    UINT Flags;
} KMT_ALLOCINFO_;
typedef struct {
    UINT hDevice;
    UINT hResource;
    UINT hGlobalShare;
    const void *pPrivateRuntimeData;
    UINT PrivateRuntimeDataSize;
    const void *pPrivateDriverData;
    UINT PrivateDriverDataSize;
    UINT NumAllocations;
    KMT_ALLOCINFO_ *pAllocationInfo;
    UINT Flags;
    HANDLE hPrivateRuntimeResourceHandle;
} KMT_CREATEALLOC_;
typedef struct {
    UINT hDevice;
    UINT hResource;
    const UINT *phAllocationList;
    UINT AllocationCount;
} KMT_DESTROYALLOC_;
typedef struct {
    UINT hAdapter;
    UINT hDevice;
    UINT Type;
    UINT Flags;
    void *pPrivateDriverData;
    UINT PrivateDriverDataSize;
    UINT hContext;
} KMT_ESCAPE_;

struct prot_racer_arg {
    void *buf;
    size_t sz;
    DWORD prot_alt;
    volatile LONG stop;
};

static DWORD WINAPI prot_racer_thread(void *vp)
{
    struct prot_racer_arg *a = (struct prot_racer_arg *)vp;
    DWORD oldp = 0;
    while (!InterlockedCompareExchange(&a->stop, 0, 0)) {
        VirtualProtect(a->buf, a->sz, a->prot_alt, &oldp);
        SwitchToThread();
        VirtualProtect(a->buf, a->sz, PAGE_READWRITE, &oldp);
        SwitchToThread();
    }
    VirtualProtect(a->buf, a->sz, PAGE_READWRITE, &oldp);
    return 0;
}

static void test_d3dkmt_h19b2(void)
{
    HMODULE gdi = LoadLibraryA("gdi32.dll");
    CHECK(gdi != NULL, "LoadLibrary(gdi32.dll) failed");
    if (!gdi) return;
    kmt_fn pEnum2 = (kmt_fn)GetProcAddress(gdi, "D3DKMTEnumAdapters2");
    kmt_fn pCreateDev = (kmt_fn)GetProcAddress(gdi, "D3DKMTCreateDevice");
    kmt_fn pDestroyDev = (kmt_fn)GetProcAddress(gdi, "D3DKMTDestroyDevice");
    kmt_fn pCloseAd = (kmt_fn)GetProcAddress(gdi, "D3DKMTCloseAdapter");
    kmt_fn pCreateAlloc = (kmt_fn)GetProcAddress(gdi, "D3DKMTCreateAllocation");
    kmt_fn pDestroyAlloc = (kmt_fn)GetProcAddress(gdi, "D3DKMTDestroyAllocation");
    kmt_fn pEscape = (kmt_fn)GetProcAddress(gdi, "D3DKMTEscape");
    CHECK(pEnum2 && pCreateDev && pDestroyDev && pCloseAd && pCreateAlloc && pDestroyAlloc && pEscape,
          "missing D3DKMT exports");
    if (!pEnum2 || !pCreateDev || !pCreateAlloc || !pEscape) return;

    KMT_ADAPTERINFO_ ads[16];
    KMT_ENUMADAPTERS2_ en = { 16, ads };
    NTSTATUS_ st = pEnum2(&en);
    CHECK(st == KMT_ST_SUCCESS && en.NumAdapters > 0, "D3DKMTEnumAdapters2 st=%#lx n=%lu", (unsigned long)st, (unsigned long)en.NumAdapters);
    if (st != KMT_ST_SUCCESS || !en.NumAdapters) return;

    UINT hAd = ads[0].hAdapter;
    KMT_CREATEDEVICE_ cd;
    memset(&cd, 0, sizeof cd);
    cd.hAdapter = hAd;
    st = pCreateDev(&cd);
    CHECK(st == KMT_ST_SUCCESS && cd.hDevice != 0, "D3DKMTCreateDevice st=%#lx", (unsigned long)st);
    if (st != KMT_ST_SUCCESS) {
        for (ULONG i = 0; i < en.NumAdapters; i++) { KMT_CLOSEADAPTER_ ca = { ads[i].hAdapter }; pCloseAd(&ca); }
        return;
    }

    /* 4a. Normal create + escape */
    BYTE rt_in[32], drv_in[32], adrv_in[32];
    memset(rt_in, 0x11, sizeof rt_in);
    memset(drv_in, 0x22, sizeof drv_in);
    memset(adrv_in, 0x33, sizeof adrv_in);
    KMT_ALLOCINFO_ ai;
    memset(&ai, 0, sizeof ai);
    ai.pPrivateDriverData = adrv_in;
    ai.PrivateDriverDataSize = sizeof adrv_in;
    KMT_CREATEALLOC_ ca;
    memset(&ca, 0, sizeof ca);
    ca.hDevice = cd.hDevice;
    ca.pPrivateRuntimeData = rt_in;
    ca.PrivateRuntimeDataSize = sizeof rt_in;
    ca.pPrivateDriverData = drv_in;
    ca.PrivateDriverDataSize = sizeof drv_in;
    ca.pAllocationInfo = &ai;
    ca.NumAllocations = 1;
    ca.Flags = 1 /* CREATE_RESOURCE */;
    st = pCreateAlloc(&ca);
    CHECK(st == KMT_ST_SUCCESS && ca.hResource != 0 && ai.hAllocation != 0,
          "D3DKMTCreateAllocation basic failed st=%#lx", (unsigned long)st);

    /* 4b. Concurrent PAGE_NOACCESS racer on D3DKMTEscape payload: must never AV host/guest */
    BYTE *rbuf = (BYTE *)VirtualAlloc(NULL, 65536, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(rbuf != NULL, "VirtualAlloc 64KiB failed");
    if (rbuf && ca.hResource) {
        memset(rbuf, 0x42, 65536);
        struct prot_racer_arg arg = { rbuf, 65536, PAGE_NOACCESS, 0 };
        HANDLE th = CreateThread(NULL, 0, prot_racer_thread, &arg, 0, NULL);
        CHECK(th != NULL, "CreateThread prot_racer failed");
        int avs = 0, bad_st = 0;
        g_veh_want = EXCEPTION_ACCESS_VIOLATION;
        for (int i = 0; i < 200; i++) {
            KMT_ESCAPE_ esc;
            memset(&esc, 0, sizeof esc);
            esc.hAdapter = hAd;
            esc.hDevice = cd.hDevice;
            esc.Type = 0x80000000u; /* KMT_ESCAPE_UPDATE_RESOURCE_DATA */
            esc.pPrivateDriverData = rbuf;
            esc.PrivateDriverDataSize = 65536;
            esc.hContext = ca.hResource;
            if (!setjmp(g_jb)) {
                g_veh_armed = 1;
                NTSTATUS_ es = pEscape(&esc);
                g_veh_armed = 0;
                if (es != KMT_ST_SUCCESS && es != KMT_ST_INVALID_PARAMETER && es != KMT_ST_ACCESS_VIOLATION && es != KMT_ST_NO_MEMORY)
                    bad_st++;
            } else {
                avs++;
            }
        }
        InterlockedExchange(&arg.stop, 1);
        if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
        CHECK(avs == 0, "H19B-2 D3DKMTEscape racer hit %d unexpected AVs", avs);
        CHECK(bad_st == 0, "H19B-2 D3DKMTEscape racer returned %d unexpected statuses", bad_st);

        /* Also race D3DKMTCreateAllocation pPrivateRuntimeData */
        arg.stop = 0;
        th = CreateThread(NULL, 0, prot_racer_thread, &arg, 0, NULL);
        avs = 0; bad_st = 0;
        for (int i = 0; i < 120; i++) {
            KMT_ALLOCINFO_ rai;
            memset(&rai, 0, sizeof rai);
            KMT_CREATEALLOC_ rca;
            memset(&rca, 0, sizeof rca);
            rca.hDevice = cd.hDevice;
            rca.pPrivateRuntimeData = rbuf;
            rca.PrivateRuntimeDataSize = 65536;
            rca.pAllocationInfo = &rai;
            rca.NumAllocations = 1;
            rca.Flags = 1;
            if (!setjmp(g_jb)) {
                g_veh_armed = 1;
                NTSTATUS_ rs = pCreateAlloc(&rca);
                g_veh_armed = 0;
                if (rs == KMT_ST_SUCCESS) {
                    KMT_DESTROYALLOC_ da = { cd.hDevice, rca.hResource, NULL, 0 };
                    pDestroyAlloc(&da);
                } else if (rs != KMT_ST_INVALID_PARAMETER && rs != KMT_ST_ACCESS_VIOLATION && rs != KMT_ST_NO_MEMORY) {
                    bad_st++;
                }
            } else {
                avs++;
            }
        }
        InterlockedExchange(&arg.stop, 1);
        if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
        CHECK(avs == 0, "H19B-2 D3DKMTCreateAllocation racer hit %d unexpected AVs", avs);
        CHECK(bad_st == 0, "H19B-2 D3DKMTCreateAllocation racer returned %d unexpected statuses", bad_st);

        VirtualFree(rbuf, 0, MEM_RELEASE);
    }

    if (ca.hResource) {
        KMT_DESTROYALLOC_ da = { cd.hDevice, ca.hResource, NULL, 0 };
        pDestroyAlloc(&da);
    }
    KMT_DESTROYDEVICE_ dd = { cd.hDevice };
    pDestroyDev(&dd);
    for (ULONG i = 0; i < en.NumAdapters; i++) { KMT_CLOSEADAPTER_ ca2 = { ads[i].hAdapter }; pCloseAd(&ca2); }
}

/* =========================================================================
 * 5. H19B-7 & SIB-H16A-VK32OUT: vk32_out RO-flip TOCTOU (no AV / arena leak) + vkGetDeviceFaultInfoEXT
 * ========================================================================= */
static void test_vulkan32_h19b7_vk32out(void)
{
    if (!vk_init()) {
        fprintf(stderr, "NOTE: vulkan-1.dll unavailable, skipping vk32 test\n");
        return;
    }
    LOAD(NULL, vkCreateInstance);
    if (!vkCreateInstance) return;
    VkApplicationInfo app;
    memset(&app, 0, sizeof app);
    app.sType = VK_STRUCTURE_TYPE_APPLICATION_INFO;
    app.pApplicationName = "h19_gfxvk";
    app.apiVersion = VK_API_VERSION_1_1;
    VkInstanceCreateInfo ici;
    memset(&ici, 0, sizeof ici);
    ici.sType = VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO;
    ici.pApplicationInfo = &app;
    VkInstance inst = VK_NULL_HANDLE;
    VkResult vr = vkCreateInstance(&ici, NULL, &inst);
    if (vr != VK_SUCCESS || !inst) {
        fprintf(stderr, "NOTE: vkCreateInstance failed (%d), skipping vk32 test\n", vr);
        return;
    }

    LOAD(inst, vkDestroyInstance);
    LOAD(inst, vkEnumeratePhysicalDevices);
    LOAD(inst, vkEnumerateDeviceExtensionProperties);
    LOAD(inst, vkCreateDevice);
    LOAD(inst, vkDestroyDevice);
    LOAD(inst, vkGetDeviceProcAddr);
    LOAD(inst, vkGetPhysicalDeviceProperties2);

    uint32_t npd = 0;
    vr = vkEnumeratePhysicalDevices(inst, &npd, NULL);
    if (vr != VK_SUCCESS || !npd) {
        vkDestroyInstance(inst, NULL);
        return;
    }
    VkPhysicalDevice pds[8];
    if (npd > 8) npd = 8;
    vkEnumeratePhysicalDevices(inst, &npd, pds);
    VkPhysicalDevice pd = pds[0];

    /* 5a. SIB-H16A-VK32OUT: force vk32_arena spill (>1024 B) in vkGetPhysicalDeviceProperties2
     * using a 32-node pNext chain of VkPhysicalDeviceMaintenance3Properties, while a racer thread
     * toggles the output page between PAGE_READWRITE and PAGE_READONLY.
     * On unpatched i386, vk32_conv_out raw stores AV when the page flips to RO after vk32_in_out! */
    if (vkGetPhysicalDeviceProperties2) {
        BYTE *pg = (BYTE *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        CHECK(pg != NULL, "VirtualAlloc vk32out buf failed");
        if (pg) {
            VkPhysicalDeviceProperties2 *p2 = (VkPhysicalDeviceProperties2 *)pg;
            VkPhysicalDeviceMaintenance3Properties *chain =
                (VkPhysicalDeviceMaintenance3Properties *)(pg + 1024);
            const int NCHAIN = 32;
            memset(pg, 0, 8192);
            p2->sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_PROPERTIES_2;
            p2->pNext = &chain[0];
            for (int i = 0; i < NCHAIN; i++) {
                chain[i].sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_MAINTENANCE_3_PROPERTIES;
                chain[i].pNext = (i + 1 < NCHAIN) ? &chain[i + 1] : NULL;
            }
            /* Sanity non-raced call first (both arches) */
            vkGetPhysicalDeviceProperties2(pd, p2);
            CHECK(p2->properties.apiVersion != 0, "vkGetPhysicalDeviceProperties2 apiVersion==0");

#if !defined(_WIN64)
            /* On i386, vulkan32.h converts into vk32_arena before calling host ICD, so RO/NOACCESS flips
             * on the guest pages only hit vk32_in_out / vk32_conv_out (SIB-H16A-VK32OUT), never host ICD. */
            struct prot_racer_arg arg = { pg, 8192, PAGE_READONLY, 0 };
            HANDLE th = CreateThread(NULL, 0, prot_racer_thread, &arg, 0, NULL);
            CHECK(th != NULL, "CreateThread vk32out racer failed");
            int avs = 0;
            g_veh_want = EXCEPTION_ACCESS_VIOLATION;
            for (int i = 0; i < 600; i++) {
                if (!setjmp(g_jb)) {
                    g_veh_armed = 1;
                    vkGetPhysicalDeviceProperties2(pd, p2);
                    g_veh_armed = 0;
                } else {
                    avs++;
                }
            }
            InterlockedExchange(&arg.stop, 1);
            if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
            CHECK(avs == 0, "SIB-H16A-VK32OUT vkGetPhysicalDeviceProperties2 RO-flip racer hit %d AVs", avs);

            /* Also race PAGE_NOACCESS on the pNext chain page (R1 #2: vk32_conv_out VK32_PNEXT walk) */
            struct prot_racer_arg arg_na = { pg + 4096, 4096, PAGE_NOACCESS, 0 };
            VkPhysicalDeviceMaintenance3Properties *chain2 =
                (VkPhysicalDeviceMaintenance3Properties *)(pg + 4096);
            p2->pNext = &chain[0];
            for (int i = 0; i < 16; i++) {
                chain[i].sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_MAINTENANCE_3_PROPERTIES;
                chain[i].pNext = (i + 1 < 16) ? &chain[i + 1] : &chain2[0];
            }
            for (int i = 0; i < 16; i++) {
                chain2[i].sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_MAINTENANCE_3_PROPERTIES;
                chain2[i].pNext = (i + 1 < 16) ? &chain2[i + 1] : NULL;
            }
            th = CreateThread(NULL, 0, prot_racer_thread, &arg_na, 0, NULL);
            CHECK(th != NULL, "CreateThread vk32out NOACCESS racer failed");
            avs = 0;
            for (int i = 0; i < 600; i++) {
                if (!setjmp(g_jb)) {
                    g_veh_armed = 1;
                    vkGetPhysicalDeviceProperties2(pd, p2);
                    g_veh_armed = 0;
                } else {
                    avs++;
                }
            }
            InterlockedExchange(&arg_na.stop, 1);
            if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
            CHECK(avs == 0, "SIB-H16A-VK32OUT vkGetPhysicalDeviceProperties2 pNext NOACCESS racer hit %d AVs", avs);
#endif
            VirtualFree(pg, 0, MEM_RELEASE);
        }
    }

    /* 5b. H19B-7: if VK_EXT_device_fault is exposed, test vkGetDeviceFaultInfoEXT with PAGE_READONLY pAddressInfos */
    uint32_t nexts = 0;
    int has_fault_ext = 0;
    if (vkEnumerateDeviceExtensionProperties &&
        vkEnumerateDeviceExtensionProperties(pd, NULL, &nexts, NULL) == VK_SUCCESS && nexts > 0) {
        VkExtensionProperties *exts = (VkExtensionProperties *)calloc(nexts, sizeof(VkExtensionProperties));
        if (exts) {
            if (vkEnumerateDeviceExtensionProperties(pd, NULL, &nexts, exts) == VK_SUCCESS) {
                for (uint32_t i = 0; i < nexts; i++) {
                    if (strcmp(exts[i].extensionName, "VK_EXT_device_fault") == 0) {
                        has_fault_ext = 1;
                        break;
                    }
                }
            }
            free(exts);
        }
    }
    if (has_fault_ext && vkCreateDevice && vkDestroyDevice && vkGetDeviceProcAddr) {
        float prio = 1.0f;
        VkDeviceQueueCreateInfo qci;
        memset(&qci, 0, sizeof qci);
        qci.sType = VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO;
        qci.queueFamilyIndex = 0;
        qci.queueCount = 1;
        qci.pQueuePriorities = &prio;
        const char *en = "VK_EXT_device_fault";
        VkDeviceCreateInfo dci;
        memset(&dci, 0, sizeof dci);
        dci.sType = VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO;
        dci.queueCreateInfoCount = 1;
        dci.pQueueCreateInfos = &qci;
        dci.enabledExtensionCount = 1;
        dci.ppEnabledExtensionNames = &en;
        VkDevice dev = VK_NULL_HANDLE;
        if (vkCreateDevice(pd, &dci, NULL, &dev) == VK_SUCCESS && dev) {
            PFN_vkGetDeviceFaultInfoEXT pFault =
                (PFN_vkGetDeviceFaultInfoEXT)vkGetDeviceProcAddr(dev, "vkGetDeviceFaultInfoEXT");
            if (pFault) {
                BYTE *ro = (BYTE *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
                CHECK(ro != NULL, "VirtualAlloc RO fault buf failed");
                if (ro) {
                    DWORD oldp = 0;
                    VirtualProtect(ro, 4096, PAGE_READONLY, &oldp);
                    VkDeviceFaultCountsEXT cnt;
                    memset(&cnt, 0, sizeof cnt);
                    cnt.sType = VK_STRUCTURE_TYPE_DEVICE_FAULT_COUNTS_EXT;
                    cnt.addressInfoCount = 4;
                    VkDeviceFaultInfoEXT info;
                    memset(&info, 0, sizeof info);
                    info.sType = VK_STRUCTURE_TYPE_DEVICE_FAULT_INFO_EXT;
                    info.pAddressInfos = (VkDeviceFaultAddressInfoEXT *)ro;

                    g_veh_want = EXCEPTION_ACCESS_VIOLATION;
                    int av = 0;
                    VkResult fr = VK_SUCCESS;
                    if (!setjmp(g_jb)) {
                        g_veh_armed = 1;
                        fr = pFault(dev, &cnt, &info);
                        g_veh_armed = 0;
                    } else {
                        av = 1;
                    }
                    CHECK(!av, "H19B-7 vkGetDeviceFaultInfoEXT(RO pAddressInfos) caused AV");
#if !defined(_WIN64)
                    CHECK(fr == VK_ERROR_OUT_OF_HOST_MEMORY,
                          "H19B-7 i386 vkGetDeviceFaultInfoEXT(RO pAddressInfos) returned %d expected VK_ERROR_OUT_OF_HOST_MEMORY", fr);
#else
                    (void)fr;
#endif
                    VirtualFree(ro, 0, MEM_RELEASE);
                }
            }
            vkDestroyDevice(dev, NULL);
        }
    }

    vkDestroyInstance(inst, NULL);
}

int main(void)
{
    g_main_tid = GetCurrentThreadId();
    PVOID vh = AddVectoredExceptionHandler(1, veh_handler);

    test_cursoricon_h19b4();
    test_stdctrls_seh_dc();
    test_dinput_h19b12();
    test_d3dkmt_h19b2();
    test_vulkan32_h19b7_vk32out();

    if (vh) RemoveVectoredExceptionHandler(vh);

    if (g_fails) {
        fprintf(stderr, "TEST_H19_GFXVK_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H19_GFXVK_1440 OK\n");
    return 0;
}
