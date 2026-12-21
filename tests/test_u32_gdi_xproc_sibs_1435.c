/*
 * Wave 1435 regression test:
 *  1. Display DC GetCurrentObject(OBJ_BITMAP) + GetDeviceCaps (HORZRES/VERTRES/DESKTOPHORZRES/DESKTOPVERTRES)
 *     including resolution change bitmap invalidation & handle regeneration.
 *  2. Cross-process WM_DDE_EXECUTE -> WM_DDE_ACK original HGLOBAL identity preservation.
 *  3. GetKeyNameTextA truncation and n == 0 NUL-termination (Win11 26100 parity).
 *  4. Bad-vtable / NULL-slot COM pointer rejection across ole32, urlmon, and p123_com_classes
 *     (checking check_slots_nonnull=true and off-lock AppCall safety).
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <dde.h>
#include <objbase.h>
#include <ole2.h>
#include <urlmon.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static int g_failures = 0;

#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: ", __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
        g_failures++; \
    } \
} while (0)

/* ---- 1. Display DC bitmap & GetDeviceCaps ---- */
static void test_display_dc_and_caps(void)
{
    HDC hdc1 = CreateDCA("DISPLAY", NULL, NULL, NULL);
    HDC hdc2 = GetDC(NULL);
    CHECK(hdc1 != NULL && hdc2 != NULL, "CreateDCA/GetDC failed");
    if (!hdc1 || !hdc2) return;

    HBITMAP hbmp1 = (HBITMAP)GetCurrentObject(hdc1, OBJ_BITMAP);
    HBITMAP hbmp2 = (HBITMAP)GetCurrentObject(hdc2, OBJ_BITMAP);
    CHECK(hbmp1 != NULL, "GetCurrentObject(display_dc, OBJ_BITMAP) returned NULL");
    CHECK(hbmp1 == hbmp2, "display DCs should share the same bitmap handle (%p vs %p)", (void *)hbmp1, (void *)hbmp2);

    DIBSECTION dib;
    memset(&dib, 0, sizeof(dib));
    int r = GetObjectA(hbmp1, sizeof(dib), &dib);
    CHECK(r == (int)sizeof(BITMAP), "GetObjectA(DIBSECTION) expected sizeof(BITMAP)=%d got %d", (int)sizeof(BITMAP), r);

    BITMAP bm;
    memset(&bm, 0, sizeof(bm));
    r = GetObjectA(hbmp1, sizeof(bm), &bm);
    CHECK(r == (int)sizeof(BITMAP), "GetObjectA(BITMAP) failed (%d)", r);
    CHECK(bm.bmType == 0, "bmType=%ld", (long)bm.bmType);
    CHECK(bm.bmWidth == GetSystemMetrics(SM_CXVIRTUALSCREEN), "bmWidth=%ld vs SM_CXVIRTUALSCREEN=%d",
          (long)bm.bmWidth, GetSystemMetrics(SM_CXVIRTUALSCREEN));
    CHECK(bm.bmHeight == GetSystemMetrics(SM_CYVIRTUALSCREEN), "bmHeight=%ld vs SM_CYVIRTUALSCREEN=%d",
          (long)bm.bmHeight, GetSystemMetrics(SM_CYVIRTUALSCREEN));
    CHECK(bm.bmBitsPixel == 32, "bmBitsPixel=%u", (unsigned)bm.bmBitsPixel);
    CHECK(bm.bmPlanes == 1, "bmPlanes=%u", (unsigned)bm.bmPlanes);
    CHECK(bm.bmBits == NULL, "bmBits=%p", bm.bmBits);
    CHECK(bm.bmWidthBytes == bm.bmWidth * 4, "bmWidthBytes=%ld", (long)bm.bmWidthBytes);

    struct { BITMAPINFOHEADER h; RGBQUAD c[256]; } bmi;
    memset(&bmi, 0, sizeof(bmi));
    bmi.h.biSize = sizeof(BITMAPINFOHEADER);
    int gd = GetDIBits(hdc1, hbmp1, 0, 0, NULL, (LPBITMAPINFO)&bmi, DIB_RGB_COLORS);
    CHECK(gd != 0, "GetDIBits on display bitmap failed err=%lu", (unsigned long)GetLastError());
    CHECK(bmi.h.biCompression == BI_BITFIELDS, "biCompression expected BI_BITFIELDS(3) got %lu", (unsigned long)bmi.h.biCompression);

    /* Display DC bitmap cannot be deleted while selected into the shared display DC */
    DeleteObject(hbmp1);
    CHECK(GetObjectType(hbmp1) == OBJ_BITMAP, "DeleteObject(display_bmp) must not destroy shared display bitmap");
    CHECK(GetObjectA(hbmp1, sizeof(bm), &bm) == (int)sizeof(BITMAP),
          "GetObjectA after DeleteObject(display_bmp) should still succeed");
    CHECK((HBITMAP)GetCurrentObject(hdc1, OBJ_BITMAP) == hbmp1,
          "GetCurrentObject after DeleteObject(display_bmp) should return same handle");

    /* Display DC bitmap cannot be selected into a display DC or memory DC */
    CHECK(SelectObject(hdc1, hbmp1) == NULL, "SelectObject(display_dc, display_bmp) should fail");
    HDC memdc = CreateCompatibleDC(hdc1);
    CHECK(memdc != NULL, "CreateCompatibleDC failed");
    if (memdc) {
        CHECK(SelectObject(memdc, hbmp1) == NULL, "SelectObject(memdc, display_bmp) should fail");
        DeleteDC(memdc);
    }

    /* Mode change updates DESKTOPHORZRES/DESKTOPVERTRES and invalidates old display bitmap immediately */
    DEVMODEA dm_cur, dm_alt;
    memset(&dm_cur, 0, sizeof(dm_cur));
    dm_cur.dmSize = sizeof(dm_cur);
    if (EnumDisplaySettingsA(NULL, ENUM_CURRENT_SETTINGS, &dm_cur)) {
        memset(&dm_alt, 0, sizeof(dm_alt));
        dm_alt.dmSize = sizeof(dm_alt);
        BOOL found = FALSE;
        for (DWORD idx = 0; EnumDisplaySettingsA(NULL, idx, &dm_alt); idx++) {
            if (dm_alt.dmPelsWidth != dm_cur.dmPelsWidth || dm_alt.dmPelsHeight != dm_cur.dmPelsHeight) {
                found = TRUE;
                break;
            }
        }
        if (found) {
            LONG cds = ChangeDisplaySettingsExA(NULL, &dm_alt, NULL, CDS_RESET, NULL);
            if (cds == DISP_CHANGE_SUCCESSFUL) {
                CHECK(GetDeviceCaps(hdc1, HORZRES) == (int)dm_alt.dmPelsWidth,
                      "HORZRES=%d expected %lu", GetDeviceCaps(hdc1, HORZRES), (unsigned long)dm_alt.dmPelsWidth);
                CHECK(GetDeviceCaps(hdc1, VERTRES) == (int)dm_alt.dmPelsHeight,
                      "VERTRES=%d expected %lu", GetDeviceCaps(hdc1, VERTRES), (unsigned long)dm_alt.dmPelsHeight);
                CHECK(GetDeviceCaps(hdc1, DESKTOPHORZRES) == (int)dm_alt.dmPelsWidth,
                      "DESKTOPHORZRES=%d expected %lu", GetDeviceCaps(hdc1, DESKTOPHORZRES), (unsigned long)dm_alt.dmPelsWidth);
                CHECK(GetDeviceCaps(hdc1, DESKTOPVERTRES) == (int)dm_alt.dmPelsHeight,
                      "DESKTOPVERTRES=%d expected %lu", GetDeviceCaps(hdc1, DESKTOPVERTRES), (unsigned long)dm_alt.dmPelsHeight);

                /* Must observe invalidation BEFORE GetCurrentObject is called again */
                CHECK(GetObjectA(hbmp1, sizeof(bm), &bm) == 0,
                      "GetObjectA(old_hbmp) must immediately return 0 after mode change before GetCurrentObject");
                CHECK(GetObjectType(hbmp1) == 0,
                      "GetObjectType(old_hbmp) must immediately return 0 after mode change");

                HBITMAP hbmp_new = (HBITMAP)GetCurrentObject(hdc1, OBJ_BITMAP);
                CHECK(hbmp_new != NULL && hbmp_new != hbmp1,
                      "display bitmap handle should change after resolution switch (%p vs %p)",
                      (void *)hbmp_new, (void *)hbmp1);
                CHECK(GetObjectA(hbmp_new, sizeof(bm), &bm) == (int)sizeof(BITMAP) &&
                      bm.bmWidth == (LONG)dm_alt.dmPelsWidth && bm.bmHeight == (LONG)dm_alt.dmPelsHeight,
                      "new display bitmap dims %ldx%ld expected %lux%lu",
                      (long)bm.bmWidth, (long)bm.bmHeight,
                      (unsigned long)dm_alt.dmPelsWidth, (unsigned long)dm_alt.dmPelsHeight);

                ChangeDisplaySettingsExA(NULL, NULL, NULL, 0, NULL);
                /* And GetObjectType on hbmp_new before GetCurrentObject also observes invalidation */
                CHECK(GetObjectType(hbmp_new) == 0,
                      "GetObjectType(hbmp_new) must immediately return 0 after restoring mode");
            }
        }
    }

    ReleaseDC(NULL, hdc2);
    DeleteDC(hdc1);
}

/* ---- 2. Cross-process WM_DDE_EXECUTE HGLOBAL identity ---- */
static HWND g_dde_client_peer = NULL;
static int g_dde_server_done = 0;

static LRESULT CALLBACK dde_server_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_DDE_EXECUTE) {
        HGLOBAL hg = (HGLOBAL)lp;
        const char *s = hg ? (const char *)GlobalLock(hg) : NULL;
        WORD ack = (s && (strcmp(s, "[ExecCmd1]") == 0 || strcmp(s, "[ExecCmd2]") == 0)) ? 0x8000u : 0x0000u;
        if (s) GlobalUnlock(hg);
        LPARAM ack_lp = PackDDElParam(WM_DDE_ACK, ack, (UINT_PTR)hg);
        PostMessageA((HWND)wp, WM_DDE_ACK, (WPARAM)hwnd, ack_lp);
        g_dde_server_done++;
        if (g_dde_server_done == 2) {
            /* Duplicate WM_DDE_ACK for the same hg: must not double-free in user32_xproc */
            LPARAM dup_lp = PackDDElParam(WM_DDE_ACK, ack, (UINT_PTR)hg);
            PostMessageA((HWND)wp, WM_DDE_ACK, (WPARAM)hwnd, dup_lp);
            PostQuitMessage(0);
        }
        return 0;
    }
    return DefWindowProcA(hwnd, msg, wp, lp);
}

static int run_dde_server_child(const char *hex_client)
{
    g_dde_client_peer = (HWND)(uintptr_t)strtoull(hex_client, NULL, 16);
    WNDCLASSA wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = dde_server_proc;
    wc.hInstance = GetModuleHandleA(NULL);
    wc.lpszClassName = "TtDdeSrv1435";
    RegisterClassA(&wc);
    HWND srv = CreateWindowA(wc.lpszClassName, "srv", 0, 0, 0, 10, 10, NULL, NULL, wc.hInstance, NULL);
    if (!srv) return 2;
    PostMessageA(g_dde_client_peer, WM_USER + 7, (WPARAM)srv, 0);
    SetTimer(srv, 1, 8000, NULL);
    MSG m;
    while (GetMessageA(&m, NULL, 0, 0) > 0) {
        if (m.message == WM_TIMER) break;
        DispatchMessageA(&m);
    }
    DestroyWindow(srv);
    return g_dde_server_done >= 2 ? 0 : 3;
}

static HWND g_dde_srv_hwnd = NULL;
static int g_dde_ack_count = 0;
static UINT_PTR g_dde_ack_lo[2] = { 0, 0 };
static UINT_PTR g_dde_ack_hi[2] = { 0, 0 };

static LRESULT CALLBACK dde_client_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_USER + 7) {
        g_dde_srv_hwnd = (HWND)wp;
        return 0;
    }
    if (msg == WM_DDE_ACK) {
        UINT_PTR lo = 0, hi = 0;
        UnpackDDElParam(WM_DDE_ACK, lp, &lo, &hi);
        FreeDDElParam(WM_DDE_ACK, lp);
        if (g_dde_ack_count < 2) {
            g_dde_ack_lo[g_dde_ack_count] = lo;
            g_dde_ack_hi[g_dde_ack_count] = hi;
            g_dde_ack_count++;
        }
        return 0;
    }
    return DefWindowProcA(hwnd, msg, wp, lp);
}

static void test_xproc_dde_execute(void)
{
    WNDCLASSA wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = dde_client_proc;
    wc.hInstance = GetModuleHandleA(NULL);
    wc.lpszClassName = "TtDdeCli1435";
    RegisterClassA(&wc);
    HWND cli = CreateWindowA(wc.lpszClassName, "cli", 0, 0, 0, 10, 10, NULL, NULL, wc.hInstance, NULL);
    CHECK(cli != NULL, "CreateWindowA(cli) failed");
    if (!cli) return;

    char exe[MAX_PATH] = { 0 };
    GetModuleFileNameA(NULL, exe, MAX_PATH);
    char cmd[MAX_PATH + 64];
    snprintf(cmd, sizeof(cmd), "\"%s\" --dde-server %llx", exe, (unsigned long long)(uintptr_t)cli);

    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    memset(&pi, 0, sizeof(pi));
    si.cb = sizeof(si);
    BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    CHECK(ok, "CreateProcessA(dde-server) failed err=%lu", (unsigned long)GetLastError());
    if (!ok) { DestroyWindow(cli); return; }

    DWORD t0 = GetTickCount();
    MSG m;
    while (!g_dde_srv_hwnd && GetTickCount() - t0 < 8000) {
        while (PeekMessageA(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageA(&m);
        if (!g_dde_srv_hwnd) Sleep(10);
    }
    CHECK(g_dde_srv_hwnd != NULL, "timed out waiting for child DDE server hwnd");

    if (g_dde_srv_hwnd) {
        const char *cmds[2] = { "[ExecCmd1]", "[ExecCmd2]" };
        HGLOBAL hgs[2] = { NULL, NULL };
        for (int i = 0; i < 2; i++) {
            hgs[i] = GlobalAlloc(GMEM_MOVEABLE | GMEM_DDESHARE, 32);
            CHECK(hgs[i] != NULL, "GlobalAlloc failed");
            char *p = (char *)GlobalLock(hgs[i]);
            strcpy(p, cmds[i]);
            GlobalUnlock(hgs[i]);
            CHECK(PostMessageA(g_dde_srv_hwnd, WM_DDE_EXECUTE, (WPARAM)cli, (LPARAM)hgs[i]),
                  "PostMessageA(WM_DDE_EXECUTE #%d) failed", i);
        }
        t0 = GetTickCount();
        while (g_dde_ack_count < 2 && GetTickCount() - t0 < 8000) {
            while (PeekMessageA(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageA(&m);
            if (g_dde_ack_count < 2) Sleep(10);
        }
        CHECK(g_dde_ack_count == 2, "expected 2 WM_DDE_ACKs, got %d", g_dde_ack_count);
        for (int i = 0; i < g_dde_ack_count; i++) {
            CHECK(g_dde_ack_lo[i] == 0x8000u, "DDE ACK #%d lo expected 0x8000 got %#Ix", i, g_dde_ack_lo[i]);
            CHECK((HGLOBAL)g_dde_ack_hi[i] == hgs[i],
                  "DDE ACK #%d HGLOBAL mismatch: got %p expected %p", (void *)g_dde_ack_hi[i], (void *)hgs[i]);
            const char *p = (const char *)GlobalLock((HGLOBAL)g_dde_ack_hi[i]);
            CHECK(p != NULL && strcmp(p, cmds[i]) == 0, "DDE ACK #%d payload mismatch", i);
            if (p) GlobalUnlock((HGLOBAL)g_dde_ack_hi[i]);
        }
        for (int i = 0; i < 2; i++) if (hgs[i]) GlobalFree(hgs[i]);
    }

    WaitForSingleObject(pi.hProcess, 8000);
    DWORD exit_code = 99;
    GetExitCodeProcess(pi.hProcess, &exit_code);
    CHECK(exit_code == 0, "dde-server child exited with %lu", (unsigned long)exit_code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    DestroyWindow(cli);
}

/* ---- 3. GetKeyNameTextA Win11 parity ---- */
static void test_key_name_text_a(void)
{
    char buf[40];
    LONG lp = 0x1d << 16; /* Left Ctrl */
    memset(buf, 0xcc, sizeof(buf));
    int full = GetKeyNameTextA(lp, buf, (int)sizeof(buf));
    CHECK(full > 1 && full == (int)strlen(buf), "GetKeyNameTextA full len=%d str='%s'", full, buf);

    memset(buf, 0xcc, sizeof(buf));
    int trunc = GetKeyNameTextA(lp, buf, full);
    CHECK(trunc == full - 1 && trunc == (int)strlen(buf),
          "GetKeyNameTextA trunc len=%d expected %d str='%s'", trunc, full - 1, buf);

    memset(buf, 0xcc, sizeof(buf));
    int zero = GetKeyNameTextA(lp, buf, 0);
    CHECK(zero == 0 && buf[0] == '\0', "GetKeyNameTextA(n=0) ret=%d buf[0]=0x%02x", zero, (unsigned char)buf[0]);

    memset(buf, 0xcc, sizeof(buf));
    int one = GetKeyNameTextA(lp, buf, 1);
    CHECK(one == 0 && buf[0] == '\0' && (unsigned char)buf[1] == 0xcc,
          "GetKeyNameTextA(n=1) ret=%d buf[0]=0x%02x buf[1]=0x%02x", one, (unsigned char)buf[0], (unsigned char)buf[1]);

    /* Tight-buffer / page-edge probing against a PAGE_NOACCESS guard page */
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    DWORD ps = si.dwPageSize ? si.dwPageSize : 4096;
    char *pages = (char *)VirtualAlloc(NULL, (SIZE_T)ps * 2, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(pages != NULL, "VirtualAlloc failed");
    if (pages) {
        DWORD old_prot = 0;
        CHECK(VirtualProtect(pages + ps, ps, PAGE_NOACCESS, &old_prot), "VirtualProtect(PAGE_NOACCESS) failed");
        char *tight = pages + ps - (full + 1);
        SetLastError(0);
        int tr = GetKeyNameTextA(lp, tight, 100);
        CHECK(tr == full && (int)strlen(tight) == full,
              "GetKeyNameTextA tight page-edge buffer expected %d got %d err=%lu",
              full, tr, (unsigned long)GetLastError());

        /* 1 byte before guard page with n=100: needs full+1 bytes -> must fail ERROR_NOACCESS cleanly */
        char *too_tight = pages + ps - 1;
        *too_tight = 0x5a;
        SetLastError(0);
        int fr = GetKeyNameTextA(lp, too_tight, 100);
        CHECK(fr == 0 && GetLastError() == ERROR_NOACCESS && (unsigned char)*too_tight == 0x5a,
              "GetKeyNameTextA overflow into guard page ret=%d err=%lu byte=0x%02x",
              fr, (unsigned long)GetLastError(), (unsigned char)*too_tight);

        /* n=0 on PAGE_NOACCESS must fail ERROR_NOACCESS cleanly */
        SetLastError(0);
        int zr = GetKeyNameTextA(lp, pages + ps, 0);
        CHECK(zr == 0 && GetLastError() == ERROR_NOACCESS,
              "GetKeyNameTextA(n=0, PAGE_NOACCESS) ret=%d err=%lu", zr, (unsigned long)GetLastError());

        VirtualFree(pages, 0, MEM_RELEASE);
    }
}

/* ---- 4. Bad-vtable / NULL-slot COM pointer hardening & hostile-QI downcast rejection ---- */
static HRESULT WINAPI dummy_qi(void *self, REFIID riid, void **out) { (void)self; (void)riid; if (out) *out = NULL; return E_NOINTERFACE; }
static ULONG   WINAPI dummy_addref(void *self) { (void)self; return 2; }
static ULONG   WINAPI dummy_release(void *self) { (void)self; return 1; }

static char g_hostile_junk[256];
static CLSID g_hostile_clsid;
static DWORD g_hostile_mksys = 0;
static HRESULT WINAPI hostile_qi(void *self, REFIID riid, void **out) { (void)self; (void)riid; if (out) *out = g_hostile_junk; return S_OK; }
static HRESULT WINAPI hostile_get_clsid(void *self, CLSID *out) { (void)self; if (out) *out = g_hostile_clsid; return S_OK; }
static HRESULT WINAPI hostile_is_sys(void *self, DWORD *out) { (void)self; if (out) *out = g_hostile_mksys; return S_OK; }
static HRESULT WINAPI hostile_stub(void *self) { (void)self; return E_NOTIMPL; }

static void *g_fake_bc_param = NULL;
static HRESULT WINAPI fake_bc_get_param(void *self, LPOLESTR key, IUnknown **out)
{
    (void)self; (void)key;
    if (out) *out = (IUnknown *)g_fake_bc_param;
    return S_OK;
}

struct FakeCom {
    void *vtbl;
    char pad[128];
};

static void test_com_vtable_hardening(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx failed %#lx", (unsigned long)hr);

    /* Case A: NULL vtbl */
    struct FakeCom null_vtbl_obj = { NULL };
    /* Case B: vtbl with NULL slot 0 */
    void *vtbl_null0[24];
    memset(vtbl_null0, 0, sizeof(vtbl_null0));
    struct FakeCom null_slot0_obj = { vtbl_null0 };
    /* Case C: vtbl with valid QI/AddRef/Release (slots 0..2), NULL slot 3, bogus unmapped slot 4 */
    void *vtbl_null3[24];
    memset(vtbl_null3, 0, sizeof(vtbl_null3));
    vtbl_null3[0] = (void *)dummy_qi;
    vtbl_null3[1] = (void *)dummy_addref;
    vtbl_null3[2] = (void *)dummy_release;
    vtbl_null3[3] = NULL;
    vtbl_null3[4] = (void *)(uintptr_t)0x1234;
    struct FakeCom null_slot3_obj = { vtbl_null3 };

    /* ole32_ole.cpp */
    GUID g = { 0 };
    hr = ReadClassStg((IStorage *)&null_slot3_obj, &g);
    CHECK(hr == E_INVALIDARG, "ReadClassStg(null_slot3) expected E_INVALIDARG got %#lx", (unsigned long)hr);
    hr = WriteClassStg((IStorage *)&null_slot3_obj, &g);
    CHECK(hr == E_INVALIDARG, "WriteClassStg(null_slot3) expected E_INVALIDARG got %#lx", (unsigned long)hr);
    hr = OleSetContainedObject((IUnknown *)&null_vtbl_obj, TRUE);
    CHECK(hr == E_INVALIDARG, "OleSetContainedObject(null_vtbl) expected E_INVALIDARG got %#lx", (unsigned long)hr);
    hr = OleRun((IUnknown *)&null_slot0_obj);
    CHECK(hr == E_INVALIDARG, "OleRun(null_slot0) expected E_INVALIDARG got %#lx", (unsigned long)hr);

    /* ole32_ext.cpp */
    IUnknown *copy_out = NULL;
    hr = CoCopyProxy((IUnknown *)&null_slot0_obj, &copy_out);
    CHECK(hr == E_INVALIDARG && copy_out == NULL, "CoCopyProxy(null_slot0) got %#lx", (unsigned long)hr);
    IMoniker *cmk = NULL;
    hr = CreateClassMoniker(&CLSID_StdGlobalInterfaceTable, &cmk);
    CHECK(SUCCEEDED(hr) && cmk != NULL, "CreateClassMoniker failed %#lx", (unsigned long)hr);
    if (cmk) {
        hr = IMoniker_IsEqual(cmk, (IMoniker *)&null_slot3_obj);
        CHECK(hr == E_INVALIDARG, "ClassMoniker::IsEqual(null_slot3) got %#lx", (unsigned long)hr);
        IMoniker_Release(cmk);
    }
    IPersistStorage *ps = NULL;
    hr = CreateDataCache(NULL, &CLSID_NULL, &IID_IPersistStorage, (void **)&ps);
    CHECK(SUCCEEDED(hr) && ps != NULL, "CreateDataCache failed %#lx", (unsigned long)hr);
    if (ps) {
        hr = IPersistStorage_InitNew(ps, (IStorage *)&null_slot3_obj);
        CHECK(hr == E_INVALIDARG, "DataCache::InitNew(null_slot3) got %#lx", (unsigned long)hr);
        hr = IPersistStorage_Load(ps, (IStorage *)&null_slot3_obj);
        CHECK(hr == E_INVALIDARG, "DataCache::Load(null_slot3) got %#lx", (unsigned long)hr);
        hr = IPersistStorage_SaveCompleted(ps, (IStorage *)&null_slot0_obj);
        CHECK(hr == E_INVALIDARG, "DataCache::SaveCompleted(null_slot0) got %#lx", (unsigned long)hr);
        IPersistStorage_Release(ps);
    }

    /* ole32_moniker.cpp */
    IMoniker *fmk = NULL;
    hr = CreateFileMoniker(L"C:\\test_1435.txt", &fmk);
    CHECK(SUCCEEDED(hr) && fmk != NULL, "CreateFileMoniker failed %#lx", (unsigned long)hr);
    if (fmk) {
        IMoniker *rel = NULL;
        hr = IMoniker_RelativePathTo(fmk, (IMoniker *)&null_slot0_obj, &rel);
        CHECK(hr == E_INVALIDARG && rel == NULL, "FileMoniker::RelativePathTo(null_slot0) got %#lx", (unsigned long)hr);
        hr = IMoniker_IsEqual(fmk, (IMoniker *)&null_slot3_obj);
        CHECK(hr == E_INVALIDARG, "FileMoniker::IsEqual(null_slot3) got %#lx", (unsigned long)hr);
        IMoniker_Release(fmk);
    }
    void *bound = NULL;
    hr = BindMoniker((IMoniker *)&null_slot3_obj, 0, &IID_IUnknown, &bound);
    CHECK(FAILED(hr) && bound == NULL, "BindMoniker(null_slot3) got %#lx", (unsigned long)hr);

    /* urlmon.cpp */
    hr = IsAsyncMoniker((IMoniker *)&null_slot0_obj);
    CHECK(hr == E_INVALIDARG, "IsAsyncMoniker(null_slot0) got %#lx", (unsigned long)hr);
    IMoniker *umk = NULL;
    hr = CreateURLMonikerEx(NULL, L"http://example.com/a", &umk, URL_MK_UNIFORM);
    CHECK(SUCCEEDED(hr) && umk != NULL, "CreateURLMonikerEx failed %#lx", (unsigned long)hr);
    if (umk) {
        hr = IMoniker_IsEqual(umk, (IMoniker *)&null_slot3_obj);
        CHECK(hr == E_INVALIDARG, "UrlMoniker::IsEqual(null_slot3) got %#lx", (unsigned long)hr);
        IMoniker *rel = NULL;
        hr = IMoniker_RelativePathTo(umk, (IMoniker *)&null_slot0_obj, &rel);
        CHECK(hr == E_INVALIDARG && rel == NULL, "UrlMoniker::RelativePathTo(null_slot0) got %#lx", (unsigned long)hr);
        IMoniker_Release(umk);
    }
    HMODULE hUrlmon = LoadLibraryA("urlmon.dll");
    if (hUrlmon) {
        typedef HRESULT (WINAPI *fn_canon_t)(void *, DWORD, void **);
        typedef HRESULT (WINAPI *fn_priv_t)(void *, void **);
        fn_canon_t pCanon = (fn_canon_t)GetProcAddress(hUrlmon, "CoInternetCanonicalizeIUri");
        fn_priv_t pPriv = (fn_priv_t)GetProcAddress(hUrlmon, "GetIUriPriv");
        if (pCanon) {
            void *uout = NULL;
            hr = pCanon(&null_slot0_obj, 0, &uout);
            CHECK(hr == E_INVALIDARG && uout == NULL, "CoInternetCanonicalizeIUri(null_slot0) got %#lx", (unsigned long)hr);
        }
        if (pPriv) {
            void *pout = NULL;
            hr = pPriv(&null_slot0_obj, &pout);
            CHECK(hr == E_INVALIDARG && pout == NULL, "GetIUriPriv(null_slot0) got %#lx", (unsigned long)hr);
        }
    }

    /* p123_com_classes.cpp: check_slots_nonnull=true rejects NULL slot 3 even when slots 0..2 are valid */
    static const CLSID clsid_new_moniker = { 0xecabafc6, 0x7f19, 0x11d2, { 0x97, 0x8e, 0x00, 0x00, 0xf8, 0x75, 0x7e, 0x2a } };
    static const CLSID clsid_std_ole_link = { 0x00000300, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
    IMoniker *nmk = NULL;
    hr = CoCreateInstance(&clsid_new_moniker, NULL, CLSCTX_INPROC_SERVER, &IID_IMoniker, (void **)&nmk);
    CHECK(SUCCEEDED(hr) && nmk != NULL, "CoCreateInstance(NewMoniker) failed %#lx", (unsigned long)hr);
    if (nmk) {
        hr = IMoniker_IsEqual(nmk, (IMoniker *)&null_slot3_obj);
        CHECK(hr == E_INVALIDARG, "NewMoniker::IsEqual(null_slot3) got %#lx", (unsigned long)hr);
        IMoniker_Release(nmk);
    }
    IOleObject *olink = NULL;
    hr = CoCreateInstance(&clsid_std_ole_link, NULL, CLSCTX_INPROC_SERVER, &IID_IOleObject, (void **)&olink);
    CHECK(SUCCEEDED(hr) && olink != NULL, "CoCreateInstance(StdOleLink) failed %#lx", (unsigned long)hr);
    if (olink) {
        hr = IOleObject_SetClientSite(olink, (IOleClientSite *)&null_slot0_obj);
        CHECK(hr == E_INVALIDARG, "StdOleLink::SetClientSite(null_slot0) got %#lx", (unsigned long)hr);
        IOleObject_Release(olink);
    }

    IUnknown *dc_out = NULL;
    hr = CreateDataCache((IUnknown *)&null_slot0_obj, &CLSID_NULL, &IID_IUnknown, (void **)&dc_out);
    CHECK(hr == E_INVALIDARG && dc_out == NULL, "CreateDataCache(bad outer) got %#lx", (unsigned long)hr);

    /* Hostile-QI & spoofed-vtable downcast rejection */
    memset(g_hostile_junk, 0x55, sizeof(g_hostile_junk));
    void *hostile_vtbl[24];
    for (int i = 0; i < 24; i++) hostile_vtbl[i] = (void *)hostile_stub;
    hostile_vtbl[0] = (void *)hostile_qi;
    hostile_vtbl[1] = (void *)dummy_addref;
    hostile_vtbl[2] = (void *)dummy_release;
    hostile_vtbl[3] = (void *)hostile_get_clsid;
    hostile_vtbl[22] = (void *)hostile_is_sys;
    struct FakeCom hostile_obj;
    memset(&hostile_obj, 0x41, sizeof(hostile_obj));
    hostile_obj.vtbl = hostile_vtbl;

    /* 1. ObjrefMoniker::IsEqual must not downcast hostile QI result */
    static const CLSID clsid_objref_mk = { 0x00000327, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
    IMoniker *omk = NULL;
    if (SUCCEEDED(CreateFileMoniker(L"C:\\dummy_obj.txt", &fmk)) && fmk) {
        hr = CreateObjrefMoniker((IUnknown *)fmk, &omk);
        IMoniker_Release(fmk);
        fmk = NULL;
    }
    if (omk) {
        g_hostile_clsid = clsid_objref_mk;
        g_hostile_mksys = 8;
        hr = IMoniker_IsEqual(omk, (IMoniker *)&hostile_obj);
        CHECK(hr == S_FALSE, "ObjrefMoniker::IsEqual(hostile_qi) expected S_FALSE got %#lx", (unsigned long)hr);
        IMoniker_Release(omk);
    }

    /* 2. NewMoniker::IsEqual must not downcast hostile QI result */
    hr = CoCreateInstance(&clsid_new_moniker, NULL, CLSCTX_INPROC_SERVER, &IID_IMoniker, (void **)&nmk);
    if (SUCCEEDED(hr) && nmk) {
        g_hostile_clsid = clsid_new_moniker;
        g_hostile_mksys = 0;
        hr = IMoniker_IsEqual(nmk, (IMoniker *)&hostile_obj);
        CHECK(hr == S_FALSE, "NewMoniker::IsEqual(hostile_qi) expected S_FALSE got %#lx", (unsigned long)hr);
        IMoniker_Release(nmk);
        nmk = NULL;
    }

    /* 3. FileMoniker::ours<FileMoniker> must reject spoofed vtable copy */
    hr = CreateFileMoniker(L"C:\\spoof_target.txt", &fmk);
    if (SUCCEEDED(hr) && fmk) {
        struct FakeCom spoofed_fmk;
        memset(&spoofed_fmk, 0x41, sizeof(spoofed_fmk));
        spoofed_fmk.vtbl = *(void **)fmk; /* copies real FileMoniker vtable ptr! */
        /* Calling RelativePathTo: if ours<FileMoniker> fell for spoofed vtbl, reading spoofed_fmk as FileMoniker would crash */
        IMoniker *rel = NULL;
        hr = IMoniker_RelativePathTo(fmk, (IMoniker *)&spoofed_fmk, &rel);
        /* RelativePathTo returns MK_S_HIM and AddRefs other — wait: spoofed_fmk's vtbl[1] is real AddRef which would write refs_ inside spoofed_fmk.pad safely! */
        CHECK(hr == MK_S_HIM && rel == (IMoniker *)&spoofed_fmk,
              "FileMoniker::RelativePathTo(spoofed_vtbl) expected MK_S_HIM got %#lx", (unsigned long)hr);
        IMoniker_Release(fmk);
        fmk = NULL;
    }

    /* 4. BindStatusCallbackHolder must reject hostile QI & bad-vtable cur in _BSCB_Holder_ */
    IBindCtx *bc = NULL;
    if (SUCCEEDED(CreateBindCtx(0, &bc)) && bc) {
        IBindCtx_RegisterObjectParam(bc, (LPOLESTR)L"_BSCB_Holder_", (IUnknown *)&hostile_obj);
        hr = RevokeBindStatusCallback(bc, (IBindStatusCallback *)&null_slot3_obj);
        CHECK(hr == E_FAIL || hr == S_OK, "RevokeBindStatusCallback(hostile _BSCB_Holder_) crashed or unexpected %#lx", (unsigned long)hr);
        IBindCtx_Release(bc);
    }
    /* Fake IBindCtx returning null_slot0_obj for _BSCB_Holder_: RevokeBindStatusCallback must not crash on cur->Release() */
    void *fake_bc_vtbl[16];
    for (int i = 0; i < 16; i++) fake_bc_vtbl[i] = (void *)hostile_stub;
    fake_bc_vtbl[0] = (void *)dummy_qi;
    fake_bc_vtbl[1] = (void *)dummy_addref;
    fake_bc_vtbl[2] = (void *)dummy_release;
    fake_bc_vtbl[10] = (void *)fake_bc_get_param; /* IBindCtx::GetObjectParam */
    struct FakeCom fake_bc_obj;
    memset(&fake_bc_obj, 0, sizeof(fake_bc_obj));
    fake_bc_obj.vtbl = fake_bc_vtbl;
    g_fake_bc_param = &null_slot0_obj;
    hr = RevokeBindStatusCallback((IBindCtx *)&fake_bc_obj, (IBindStatusCallback *)&null_slot3_obj);
    CHECK(hr == E_FAIL, "RevokeBindStatusCallback(null_slot0 _BSCB_Holder_) expected E_FAIL got %#lx", (unsigned long)hr);

    CoUninitialize();
}

int main(int argc, char **argv)
{
    if (argc >= 3 && strcmp(argv[1], "--dde-server") == 0) {
        return run_dde_server_child(argv[2]);
    }
    test_display_dc_and_caps();
    test_xproc_dde_execute();
    test_key_name_text_a();
    test_com_vtable_hardening();

    if (g_failures == 0) {
        printf("U32_GDI_XPROC_SIBS_1435 OK\n");
        return 0;
    }
    printf("U32_GDI_XPROC_SIBS_1435 FAIL (%d)\n", g_failures);
    return 1;
}
