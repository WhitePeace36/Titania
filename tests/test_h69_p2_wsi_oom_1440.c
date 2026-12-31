/*
 * Regression test for Hunt 69 H69-WSI-01 (P2) + P3 locked-STL OOM guards (dual-arch x64 + i386):
 *   1. DirectInput (src/dinput.cpp): DeviceT::EnumObjects locked snapshot copy via try_vec_grow +
 *      try_str_reserve (A/W, keyboard+mouse, filters, DIENUM_STOP, invalid cb, 4-thread concurrency).
 *   2. OpenGL (src/opengl.cpp): destroy_ectx / creation_done gl_create_cv + try_vec_grow under
 *      concurrent wglShareLists/wglDeleteContext, plus gl_sw_sem_del pre-lock try_vec_grow &
 *      GL_INVALID_VALUE/GL_OUT_OF_MEMORY handling.
 *   3. Wayland WSI (src/wayland.cpp, src/wayland_popup.cpp, src/wayland_input.cpp,
 *      src/wayland_foreign.cpp): intrusive wl_state_guard head/middle/tail unlink on
 *      maximize/minimize/restore/destroy, >8 child popups exercising SBO[8]+try_vec_grow,
 *      and display-mode emulation (mon_list_reserve / mon_retired).
 *   4. XInput (src/xinput.cpp): SteamVirtualGamepadInfo short/long (>64B) filter_watch_file
 *      updates under xi.lock + XInputGetState/XInputSetState/XInputEnable stress.
 *   5. HID & Audio sanity (src/hid.cpp, src/audio_pw.cpp): HidD_GetHidGuid + waveOutOpen/Close.
 */
#define DIRECTINPUT_VERSION 0x0800
#define COBJMACROS
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#include <windows.h>
#include <dinput.h>
#include <GL/gl.h>
#include <mmsystem.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static volatile LONG g_checks;
static volatile LONG g_fails;

#define CHECK(cond, fmt, ...) do { \
    InterlockedIncrement(&g_checks); \
    if (!(cond)) { \
        InterlockedIncrement(&g_fails); \
        fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
    } \
} while (0)

/* =========================================================================
 * 1. DirectInput DeviceT::EnumObjects (A + W, filters, DIENUM_STOP, MT)
 * ========================================================================= */
typedef struct {
    int count;
    int named;
    int stop_at;
} DiEnumCtx;

static BOOL CALLBACK di_enum_a(LPCDIDEVICEOBJECTINSTANCEA inst, LPVOID ctx)
{
    DiEnumCtx *c = (DiEnumCtx *)ctx;
    if (!inst || inst->dwSize < sizeof(DIDEVICEOBJECTINSTANCE_DX3A)) return DIENUM_STOP;
    c->count++;
    if (inst->tszName[0] != '\0') c->named++;
    return (c->stop_at > 0 && c->count >= c->stop_at) ? DIENUM_STOP : DIENUM_CONTINUE;
}

static BOOL CALLBACK di_enum_w(LPCDIDEVICEOBJECTINSTANCEW inst, LPVOID ctx)
{
    DiEnumCtx *c = (DiEnumCtx *)ctx;
    if (!inst || inst->dwSize < sizeof(DIDEVICEOBJECTINSTANCE_DX3W)) return DIENUM_STOP;
    c->count++;
    if (inst->tszName[0] != 0) c->named++;
    return (c->stop_at > 0 && c->count >= c->stop_at) ? DIENUM_STOP : DIENUM_CONTINUE;
}

typedef struct {
    IDirectInputDevice8W *dev;
    int expected_count;
} DiMtCtx;

static DWORD WINAPI di_enum_thread(void *arg)
{
    DiMtCtx *m = (DiMtCtx *)arg;
    for (int i = 0; i < 40; i++) {
        DiEnumCtx c = { 0, 0, 0 };
        HRESULT hr = m->dev->lpVtbl->EnumObjects(m->dev, di_enum_w, &c, DIDFT_ALL);
        CHECK(hr == DI_OK, "MT EnumObjects hr=0x%08lx", (unsigned long)hr);
        CHECK(c.count == m->expected_count && c.named == c.count,
              "MT EnumObjects count=%d named=%d want=%d", c.count, c.named, m->expected_count);
    }
    return 0;
}

static void test_dinput_enum_objects(void)
{
    HINSTANCE hinst = GetModuleHandleW(NULL);
    IDirectInput8A *diA = NULL;
    IDirectInput8W *diW = NULL;
    HRESULT hr = DirectInput8Create(hinst, DIRECTINPUT_VERSION, &IID_IDirectInput8A, (void **)&diA, NULL);
    CHECK(hr == DI_OK && diA != NULL, "DirectInput8Create A hr=0x%08lx", (unsigned long)hr);
    hr = DirectInput8Create(hinst, DIRECTINPUT_VERSION, &IID_IDirectInput8W, (void **)&diW, NULL);
    CHECK(hr == DI_OK && diW != NULL, "DirectInput8Create W hr=0x%08lx", (unsigned long)hr);
    if (!diA || !diW) {
        if (diA) diA->lpVtbl->Release(diA);
        if (diW) diW->lpVtbl->Release(diW);
        return;
    }

    IDirectInputDevice8A *kbdA = NULL;
    IDirectInputDevice8W *kbdW = NULL;
    IDirectInputDevice8W *mouseW = NULL;
    CHECK(diA->lpVtbl->CreateDevice(diA, &GUID_SysKeyboard, &kbdA, NULL) == DI_OK && kbdA, "CreateDevice kbdA");
    CHECK(diW->lpVtbl->CreateDevice(diW, &GUID_SysKeyboard, &kbdW, NULL) == DI_OK && kbdW, "CreateDevice kbdW");
    CHECK(diW->lpVtbl->CreateDevice(diW, &GUID_SysMouse, &mouseW, NULL) == DI_OK && mouseW, "CreateDevice mouseW");

    if (kbdA) {
        DiEnumCtx c = { 0, 0, 0 };
        hr = kbdA->lpVtbl->EnumObjects(kbdA, di_enum_a, &c, DIDFT_ALL);
        CHECK(hr == DI_OK && c.count >= 100 && c.named == c.count,
              "kbdA EnumObjects hr=0x%08lx count=%d named=%d", (unsigned long)hr, c.count, c.named);

        DiEnumCtx stop = { 0, 0, 5 };
        hr = kbdA->lpVtbl->EnumObjects(kbdA, di_enum_a, &stop, DIDFT_ALL);
        CHECK(hr == DI_OK && stop.count == 5, "kbdA DIENUM_STOP count=%d", stop.count);

        hr = kbdA->lpVtbl->EnumObjects(kbdA, NULL, &c, DIDFT_ALL);
        CHECK(hr == DIERR_INVALIDPARAM, "kbdA NULL cb hr=0x%08lx", (unsigned long)hr);
        kbdA->lpVtbl->Release(kbdA);
    }

    if (mouseW) {
        DiEnumCtx all = { 0, 0, 0 }, axes = { 0, 0, 0 }, btns = { 0, 0, 0 };
        CHECK(mouseW->lpVtbl->EnumObjects(mouseW, di_enum_w, &all, DIDFT_ALL) == DI_OK && all.count >= 6,
              "mouseW all count=%d", all.count);
        CHECK(mouseW->lpVtbl->EnumObjects(mouseW, di_enum_w, &axes, DIDFT_AXIS) == DI_OK && axes.count >= 2,
              "mouseW axes count=%d", axes.count);
        CHECK(mouseW->lpVtbl->EnumObjects(mouseW, di_enum_w, &btns, DIDFT_BUTTON) == DI_OK && btns.count >= 3,
              "mouseW btns count=%d", btns.count);
        mouseW->lpVtbl->Release(mouseW);
    }

    if (kbdW) {
        DiEnumCtx base = { 0, 0, 0 };
        CHECK(kbdW->lpVtbl->EnumObjects(kbdW, di_enum_w, &base, DIDFT_ALL) == DI_OK && base.count >= 100,
              "kbdW base count=%d", base.count);
        DiMtCtx mt = { kbdW, base.count };
        HANDLE th[4];
        for (int i = 0; i < 4; i++) th[i] = CreateThread(NULL, 0, di_enum_thread, &mt, 0, NULL);
        for (int i = 0; i < 4; i++) {
            CHECK(th[i] != NULL, "CreateThread di %d", i);
            if (th[i]) { WaitForSingleObject(th[i], 10000); CloseHandle(th[i]); }
        }
        kbdW->lpVtbl->Release(kbdW);
    }

    diA->lpVtbl->Release(diA);
    diW->lpVtbl->Release(diW);
}

/* =========================================================================
 * 2. OpenGL destroy_ectx/creation_done + gl_sw_sem_del OOM/error guards
 * ========================================================================= */
typedef void (APIENTRY *pfn_glGenSemaphoresEXT)(GLsizei, GLuint *);
typedef void (APIENTRY *pfn_glDeleteSemaphoresEXT)(GLsizei, const GLuint *);
typedef GLboolean (APIENTRY *pfn_glIsSemaphoreEXT)(GLuint);

static LRESULT CALLBACK h69_wndproc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    return DefWindowProcW(h, m, w, l);
}

typedef struct {
    HDC dc;
    HGLRC base;
} GlShareCtx;

static DWORD WINAPI gl_share_worker(void *arg)
{
    GlShareCtx *c = (GlShareCtx *)arg;
    for (int i = 0; i < 12; i++) {
        HGLRC rc = wglCreateContext(c->dc);
        if (rc) {
            (void)wglShareLists(c->base, rc);
            CHECK(wglDeleteContext(rc), "wglDeleteContext worker iter=%d", i);
        }
    }
    return 0;
}

static void test_opengl_oom_guards(void)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = h69_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H69GlWnd";
    wc.style = CS_OWNDC;
    RegisterClassW(&wc);

    HWND hw = CreateWindowExW(0, wc.lpszClassName, L"H69GL", WS_POPUP,
                              0, 0, 64, 64, NULL, NULL, wc.hInstance, NULL);
    CHECK(hw != NULL, "CreateWindowW GL");
    if (!hw) return;

    HDC dc = GetDC(hw);
    PIXELFORMATDESCRIPTOR pfd;
    memset(&pfd, 0, sizeof pfd);
    pfd.nSize = sizeof pfd;
    pfd.nVersion = 1;
    pfd.dwFlags = PFD_DRAW_TO_WINDOW | PFD_SUPPORT_OPENGL | PFD_DOUBLEBUFFER;
    pfd.iPixelType = PFD_TYPE_RGBA;
    pfd.cColorBits = 32;
    pfd.cDepthBits = 24;
    int pf = ChoosePixelFormat(dc, &pfd);
    if (pf <= 0 || !SetPixelFormat(dc, pf, &pfd)) {
        ReleaseDC(hw, dc);
        DestroyWindow(hw);
        return;
    }

    HGLRC base = wglCreateContext(dc);
    if (!base) {
        ReleaseDC(hw, dc);
        DestroyWindow(hw);
        return;
    }

    /* Concurrent wglShareLists + wglDeleteContext exercises g->creating / destroy_ectx / creation_done */
    GlShareCtx sctx = { dc, base };
    HANDLE th[3];
    for (int i = 0; i < 3; i++) th[i] = CreateThread(NULL, 0, gl_share_worker, &sctx, 0, NULL);
    for (int i = 0; i < 3; i++) {
        if (th[i]) { WaitForSingleObject(th[i], 15000); CloseHandle(th[i]); }
    }

    if (wglMakeCurrent(dc, base)) {
        pfn_glGenSemaphoresEXT pGen = (pfn_glGenSemaphoresEXT)wglGetProcAddress("glGenSemaphoresEXT");
        pfn_glDeleteSemaphoresEXT pDel = (pfn_glDeleteSemaphoresEXT)wglGetProcAddress("glDeleteSemaphoresEXT");
        pfn_glIsSemaphoreEXT pIs = (pfn_glIsSemaphoreEXT)wglGetProcAddress("glIsSemaphoreEXT");
        if (pGen && pDel) {
            while (glGetError() != GL_NO_ERROR) {}
            /* Negative count -> GL_INVALID_VALUE */
            GLuint dummy = 0;
            pDel(-1, &dummy);
            GLenum err = glGetError();
            CHECK(err == GL_INVALID_VALUE, "glDeleteSemaphoresEXT(-1) err=0x%x", (unsigned)err);

            /* Huge unreadable count -> GL_INVALID_VALUE or GL_OUT_OF_MEMORY, never abort */
            pDel(0x7FFFFFFF, &dummy);
            err = glGetError();
            CHECK(err == GL_INVALID_VALUE || err == GL_OUT_OF_MEMORY,
                  "glDeleteSemaphoresEXT(INT_MAX) err=0x%x", (unsigned)err);

            /* Batch > 16 semaphores (exceeds guest_array<GLuint, 16> SBO) */
            GLuint ids[32];
            memset(ids, 0, sizeof ids);
            pGen(32, ids);
            err = glGetError();
            CHECK(err == GL_NO_ERROR, "glGenSemaphoresEXT(32) err=0x%x", (unsigned)err);
            for (int i = 0; i < 32; i++) CHECK(ids[i] != 0, "sem id[%d] != 0", i);
            pDel(32, ids);
            err = glGetError();
            CHECK(err == GL_NO_ERROR, "glDeleteSemaphoresEXT(32) err=0x%x", (unsigned)err);
            if (pIs) CHECK(pIs(ids[0]) == GL_FALSE, "deleted sem is FALSE");

            /* Zero count and zero IDs */
            GLuint zeros[4] = { 0, 0, 0, 0 };
            pDel(0, zeros);
            pDel(4, zeros);
            CHECK(glGetError() == GL_NO_ERROR, "glDeleteSemaphoresEXT(zeros) ok");
        }
        wglMakeCurrent(NULL, NULL);
    }

    CHECK(wglDeleteContext(base), "wglDeleteContext base");
    ReleaseDC(hw, dc);
    DestroyWindow(hw);
}

/* =========================================================================
 * 3. Wayland WSI / User32 state_guards, >8 child popups, monitor reserve
 * ========================================================================= */
static void test_wsi_window_popups_and_monitors(void)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = h69_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H69WsiWnd";
    RegisterClassW(&wc);

    /* 20 toplevels exercising intrusive wl_state_guard link/unlink (head, middle, tail) */
    HWND tops[20];
    for (int i = 0; i < 20; i++) {
        tops[i] = CreateWindowExW(0, wc.lpszClassName, L"H69Top", WS_OVERLAPPEDWINDOW,
                                  10 + i * 4, 10 + i * 4, 200, 150, NULL, NULL, wc.hInstance, NULL);
        CHECK(tops[i] != NULL, "CreateWindowW top[%d]", i);
        if (tops[i]) {
            ShowWindow(tops[i], SW_SHOWNORMAL);
            ShowWindow(tops[i], SW_MAXIMIZE);
            ShowWindow(tops[i], SW_MINIMIZE);
            ShowWindow(tops[i], SW_RESTORE);
        }
    }
    /* Destroy middle, then head, then tail to test intrusive doubly-linked list unlink */
    for (int i = 5; i < 15; i++) if (tops[i]) { CHECK(DestroyWindow(tops[i]), "Destroy top[%d]", i); tops[i] = NULL; }
    for (int i = 0; i < 5; i++) if (tops[i]) { CHECK(DestroyWindow(tops[i]), "Destroy top[%d]", i); tops[i] = NULL; }
    for (int i = 15; i < 20; i++) if (tops[i]) { CHECK(DestroyWindow(tops[i]), "Destroy top[%d]", i); tops[i] = NULL; }

    /* Parent with 12 owned popups (> SBO[8] in map_child_popups / unmap_child_popups) */
    HWND par = CreateWindowExW(0, wc.lpszClassName, L"H69Par", WS_OVERLAPPEDWINDOW,
                               50, 50, 320, 240, NULL, NULL, wc.hInstance, NULL);
    CHECK(par != NULL, "CreateWindowW parent");
    if (par) {
        ShowWindow(par, SW_SHOWNORMAL);
        HWND pops[12];
        for (int i = 0; i < 12; i++) {
            pops[i] = CreateWindowExW(WS_EX_TOOLWINDOW, wc.lpszClassName, L"H69Pop", WS_POPUP,
                                      60 + i * 10, 60 + i * 8, 64, 48, par, NULL, wc.hInstance, NULL);
            CHECK(pops[i] != NULL, "CreateWindowW pop[%d]", i);
            if (pops[i]) ShowWindow(pops[i], SW_SHOWNOACTIVATE);
        }
        SetWindowPos(par, NULL, 80, 80, 360, 260, SWP_NOZORDER | SWP_NOACTIVATE);
        ShowWindow(par, SW_MINIMIZE);
        ShowWindow(par, SW_RESTORE);
        ShowWindow(par, SW_HIDE);
        ShowWindow(par, SW_SHOWNORMAL);
        for (int i = 0; i < 12; i++) if (pops[i]) DestroyWindow(pops[i]);
        DestroyWindow(par);
    }

    /* Display mode enumeration & restore (exercises mon_list_reserve / mon_retired) */
    DEVMODEW dm;
    memset(&dm, 0, sizeof dm);
    dm.dmSize = sizeof dm;
    CHECK(EnumDisplaySettingsW(NULL, ENUM_CURRENT_SETTINGS, &dm) != FALSE, "EnumDisplaySettingsW current");
    LONG cds = ChangeDisplaySettingsW(NULL, 0);
    CHECK(cds == DISP_CHANGE_SUCCESSFUL, "ChangeDisplaySettingsW reset=%ld", (long)cds);
}

/* =========================================================================
 * 4. XInput long filter_watch_file + RumbleJobs / HID / Audio sanity
 * ========================================================================= */
typedef DWORD (WINAPI *pfn_XInputGetState)(DWORD, void *);
typedef DWORD (WINAPI *pfn_XInputSetState)(DWORD, void *);
typedef void  (WINAPI *pfn_XInputEnable)(BOOL);
typedef void  (WINAPI *pfn_HidD_GetHidGuid)(GUID *);

static void test_xinput_hid_audio(void)
{
    HMODULE xi = LoadLibraryA("xinput1_4.dll");
    CHECK(xi != NULL, "LoadLibrary xinput1_4");
    if (xi) {
        pfn_XInputGetState pGet = (pfn_XInputGetState)GetProcAddress(xi, "XInputGetState");
        pfn_XInputSetState pSet = (pfn_XInputSetState)GetProcAddress(xi, "XInputSetState");
        pfn_XInputEnable pEn = (pfn_XInputEnable)GetProcAddress(xi, "XInputEnable");
        CHECK(pGet && pSet && pEn, "xinput exports");
        if (pGet && pSet && pEn) {
            /* Short (<=15B SSO) and long (>96B heap) SteamVirtualGamepadInfo strings */
            const char *paths[3] = {
                "/tmp/a.vdf",
                "/tmp/titania_h69_long_steam_virtual_gamepad_filter_watch_file_exceeding_sso_capacity_0123456789abcdef.vdf",
                ""
            };
            BYTE st[32];
            WORD vib[2] = { 12000, 6000 };
            for (int r = 0; r < 3; r++) {
                SetEnvironmentVariableA("SteamVirtualGamepadInfo", paths[r][0] ? paths[r] : NULL);
                for (DWORD u = 0; u < 4; u++) {
                    DWORD rc = pGet(u, st);
                    CHECK(rc == ERROR_SUCCESS || rc == ERROR_DEVICE_NOT_CONNECTED, "XInputGetState(%lu)=%lu", (unsigned long)u, (unsigned long)rc);
                    DWORD sr = pSet(u, vib);
                    CHECK(sr == ERROR_SUCCESS || sr == ERROR_DEVICE_NOT_CONNECTED, "XInputSetState(%lu)=%lu", (unsigned long)u, (unsigned long)sr);
                }
                pEn(r & 1 ? TRUE : FALSE);
                Sleep(15);
            }
            pEn(TRUE);
        }
        FreeLibrary(xi);
    }

    HMODULE hid = LoadLibraryA("hid.dll");
    CHECK(hid != NULL, "LoadLibrary hid.dll");
    if (hid) {
        pfn_HidD_GetHidGuid pGuid = (pfn_HidD_GetHidGuid)GetProcAddress(hid, "HidD_GetHidGuid");
        CHECK(pGuid != NULL, "HidD_GetHidGuid export");
        if (pGuid) {
            GUID g;
            memset(&g, 0, sizeof g);
            pGuid(&g);
            CHECK(g.Data1 == 0x4D1E55B2u, "HidGuid Data1=0x%08lx", (unsigned long)g.Data1);
        }
        FreeLibrary(hid);
    }

    /* Audio: waveOutOpen / waveOutClose (exercises audio backend open/close cleanly) */
    WAVEFORMATEX wf;
    memset(&wf, 0, sizeof wf);
    wf.wFormatTag = WAVE_FORMAT_PCM;
    wf.nChannels = 2;
    wf.nSamplesPerSec = 48000;
    wf.wBitsPerSample = 16;
    wf.nBlockAlign = 4;
    wf.nAvgBytesPerSec = 48000 * 4;
    HWAVEOUT hwo = NULL;
    MMRESULT mr = waveOutOpen(&hwo, WAVE_MAPPER, &wf, 0, 0, CALLBACK_NULL);
    if (mr == MMSYSERR_NOERROR && hwo) {
        CHECK(waveOutClose(hwo) == MMSYSERR_NOERROR, "waveOutClose");
    }
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    test_dinput_enum_objects();
    test_opengl_oom_guards();
    test_wsi_window_popups_and_monitors();
    test_xinput_hid_audio();

    if (g_fails == 0) {
        printf("TEST_H69_P2_WSI_OOM_1440 OK (%ld checks)\n", (long)g_checks);
        return 0;
    }
    printf("TEST_H69_P2_WSI_OOM_1440 FAIL (%ld/%ld failed)\n", (long)g_fails, (long)g_checks);
    return 1;
}
