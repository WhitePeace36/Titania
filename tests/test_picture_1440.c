/* The way of a picture to the screen: what a program sees of it.
 *   test_picture_1440.exe handle      vkGetMemoryWin32HandleKHR writes the program's memory without Titania's Vulkan lock
 *                                     (bug: a pointer that cannot be written ended the process instead of raising)
 *   test_picture_1440.exe gone        wglMakeCurrent with the DC of a destroyed window that is not the current one: error 2004
 *                                     (recorded on Windows 11, sweep112 q1440.wgl.dc_destroyed_window, x64 and x86; bug: 6)
 *   test_picture_1440.exe minimized   on a compositor: SwapBuffers with swap interval 1 in a window that gets no frame callbacks
 *                                     goes on at the refresh rate (bug: 100 ms a frame) */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "vk_common.h"
#include <GL/gl.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL line %d: %s: ", __LINE__, #c); printf(__VA_ARGS__); printf("\n"); fails++; } } while (0)

/* ------------------------------------------------------------------ handle */
static DWORD raised;
static void *bad;
static LONG CALLBACK on_fault(EXCEPTION_POINTERS *e)   /* the program makes the page writable and goes on */
{
    DWORD old;
    if (e->ExceptionRecord->ExceptionCode != EXCEPTION_ACCESS_VIOLATION || raised++) return EXCEPTION_CONTINUE_SEARCH;
    return VirtualProtect(bad, 4096, PAGE_READWRITE, &old) ? EXCEPTION_CONTINUE_EXECUTION : EXCEPTION_CONTINUE_SEARCH;
}
static PFN_vkGetMemoryWin32HandleKHR get_handle;
static VkDevice dev;
static VkMemoryGetWin32HandleInfoKHR info = { VK_STRUCTURE_TYPE_MEMORY_GET_WIN32_HANDLE_INFO_KHR, NULL, VK_NULL_HANDLE, VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_KMT_BIT };
static DWORD WINAPI ask(void *out) { return (DWORD)get_handle(dev, &info, out); }

/* 0: no device that exports memory */
static int handle(void)
{
    if (!vk_init()) return 0;
    LOAD(NULL, vkCreateInstance);
    VkApplicationInfo ai = { VK_STRUCTURE_TYPE_APPLICATION_INFO, NULL, "picture", 1, "titania-test", 1, VK_API_VERSION_1_1 };
    VkInstanceCreateInfo ici = { VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO, NULL, 0, &ai, 0, NULL, 0, NULL };
    VkInstance inst;
    if (vkCreateInstance(&ici, NULL, &inst) != VK_SUCCESS) return 0;
    LOAD(inst, vkEnumeratePhysicalDevices); LOAD(inst, vkCreateDevice); LOAD(inst, vkGetDeviceProcAddr); LOAD(inst, vkDestroyInstance);
    VkPhysicalDevice pd[8]; uint32_t n = 8;
    vkEnumeratePhysicalDevices(inst, &n, pd);
    float prio = 1;
    VkDeviceQueueCreateInfo qci = { VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO, NULL, 0, 0, 1, &prio };
    const char *de[] = { "VK_KHR_external_memory_win32" };
    VkDeviceCreateInfo dci = { VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO, NULL, 0, 1, &qci, 0, NULL, 1, de, NULL };
    for (uint32_t i = 0; i < n && !dev; i++) if (vkCreateDevice(pd[i], &dci, NULL, &dev) != VK_SUCCESS) dev = NULL;
    if (!dev) return 0;
#define D(f) PFN_##f f = (PFN_##f)vkGetDeviceProcAddr(dev, #f)
    D(vkAllocateMemory); D(vkFreeMemory); D(vkDestroyDevice);
    get_handle = (PFN_vkGetMemoryWin32HandleKHR)vkGetDeviceProcAddr(dev, "vkGetMemoryWin32HandleKHR");
    VkExportMemoryAllocateInfo ex = { VK_STRUCTURE_TYPE_EXPORT_MEMORY_ALLOCATE_INFO, NULL, VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_KMT_BIT };
    VkMemoryAllocateInfo mai = { VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO, &ex, 65536, 0 };
    CHECK(vkAllocateMemory(dev, &mai, NULL, &info.memory) == VK_SUCCESS, "memory to export");
    HANDLE first = NULL, again = NULL;
    VkResult r = get_handle(dev, &info, &first);
    CHECK(r == VK_SUCCESS && first, "%d %p", r, first);
    if (fails) return 1;
    bad = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    void *veh = AddVectoredExceptionHandler(1, on_fault);
    r = get_handle(dev, &info, bad);
    RemoveVectoredExceptionHandler(veh);
    CHECK(r == VK_SUCCESS && raised == 1 && *(HANDLE *)bad == first, "%d, %lu exceptions, %p", r, raised, *(HANDLE *)bad);
    HANDLE t = CreateThread(NULL, 0, ask, &again, 0, NULL);   /* another thread gets the lock */
    CHECK(WaitForSingleObject(t, 3000) == WAIT_OBJECT_0, "the lock is still taken");
    CHECK(again == first, "%p %p", again, first);
    if (fails) return 1;
    vkFreeMemory(dev, info.memory, NULL); vkDestroyDevice(dev, NULL); vkDestroyInstance(inst, NULL);
    return 1;
}

/* ------------------------------------------------------------------ gone, minimized */
static const PIXELFORMATDESCRIPTOR pfd = { sizeof pfd, 1, PFD_DRAW_TO_WINDOW | PFD_SUPPORT_OPENGL | PFD_DOUBLEBUFFER, PFD_TYPE_RGBA, 32 };
static HWND window(LPCWSTR cls, DWORD style)
{
    return CreateWindowExW(0, cls, L"picture", style, 0, 0, 160, 120, NULL, NULL, GetModuleHandleW(NULL), NULL);
}
static HDC gl_dc(HWND w)
{
    HDC dc = GetDC(w);
    CHECK(SetPixelFormat(dc, ChoosePixelFormat(dc, &pfd), &pfd), "%lu", GetLastError());
    return dc;
}
static void gone(void)
{
    HWND a = window(L"own", WS_OVERLAPPEDWINDOW), b = window(L"own", WS_OVERLAPPEDWINDOW), c = window(L"cached", WS_OVERLAPPEDWINDOW);
    HDC da = gl_dc(a), db = gl_dc(b), dc = gl_dc(c);
    HGLRC rc = wglCreateContext(da);
    CHECK(rc && wglMakeCurrent(db, rc) && wglMakeCurrent(da, rc), "%lu", GetLastError());
    ReleaseDC(c, dc);
    SetLastError(0xdeadbeef);
    BOOL ok = wglMakeCurrent(dc, rc);
    CHECK(!ok && GetLastError() == ERROR_INVALID_HANDLE, "a released DC, its window lives: %d %lu", ok, GetLastError());
    DestroyWindow(c);
    SetLastError(0xdeadbeef);
    ok = wglMakeCurrent(dc, rc);
    CHECK(!ok && GetLastError() == ERROR_INVALID_HANDLE, "a DC released before its window went: %d %lu", ok, GetLastError());
    DestroyWindow(b);
    SetLastError(0xdeadbeef);
    ok = wglMakeCurrent(db, rc);
    CHECK(!ok && GetLastError() == ERROR_TRANSFORM_NOT_SUPPORTED, "the DC of a destroyed window: %d %lu", ok, GetLastError());
    CHECK(wglGetCurrentContext() == rc && wglGetCurrentDC() == da, "the old context stays");
    CHECK(wglMakeCurrent(da, rc), "again: %lu", GetLastError());
    wglMakeCurrent(NULL, NULL); wglDeleteContext(rc); DestroyWindow(a);
}

#pragma pack(push, 1)
typedef struct { UINT32 cbSize; UINT32 rate[2]; ULONGLONG period; UINT32 compose[2]; ULONGLONG vblank, refresh; BYTE rest[292 - 44]; } TIMING;
#pragma pack(pop)
static HRESULT (WINAPI *timing)(HWND, TIMING *);
static ULONGLONG refreshes(void) { TIMING t = { sizeof t }; HRESULT hr = timing(NULL, &t); CHECK(hr == S_OK, "%lx", hr); return t.refresh; }
static int by_value(const void *a, const void *b) { return *(const int *)a - *(const int *)b; }
/* the middle one of 11 frames, in refreshes */
static void frames(HDC dc, const char *what)
{
    int took[11];
    for (int k = 0; k < 3; k++) { MSG m; while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m); SwapBuffers(dc); }
    ULONGLONG last = refreshes();
    for (int k = 0; k < 11; k++) {
        CHECK(SwapBuffers(dc), "%lu", GetLastError());
        ULONGLONG now = refreshes();
        took[k] = (int)(now - last); last = now;
    }
    qsort(took, 11, sizeof took[0], by_value);
    printf("%s: %d refreshes a frame\n", what, took[5]);
    CHECK(took[5] == 1, "%s: %d refreshes a frame", what, took[5]);
}
static void minimized(void)
{
    timing = (void *)GetProcAddress(LoadLibraryW(L"dwmapi.dll"), "DwmGetCompositionTimingInfo");
    HWND w = window(L"own", WS_OVERLAPPEDWINDOW | WS_VISIBLE);
    HDC dc = gl_dc(w);
    HGLRC rc = wglCreateContext(dc);
    CHECK(rc && wglMakeCurrent(dc, rc), "%lu", GetLastError());
    BOOL (WINAPI *set)(int) = (void *)wglGetProcAddress("wglSwapIntervalEXT");
    CHECK(set && set(1), "no swap interval");
    if (fails) return;
    frames(dc, "shown");
    ShowWindow(w, SW_MINIMIZE);
    frames(dc, "minimized");
    ShowWindow(w, SW_RESTORE);
    frames(dc, "shown again");
    ShowWindow(w, SW_HIDE); SwapBuffers(dc); ShowWindow(w, SW_SHOW);
    frames(dc, "hidden and shown");
    wglMakeCurrent(NULL, NULL); wglDeleteContext(rc); DestroyWindow(w);
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    const char *what = argc > 1 ? argv[1] : "";
    WNDCLASSW wc = { .style = CS_OWNDC, .lpfnWndProc = DefWindowProcW, .hInstance = GetModuleHandleW(NULL), .lpszClassName = L"own" };
    RegisterClassW(&wc);
    wc.style = 0; wc.lpszClassName = L"cached";
    RegisterClassW(&wc);
    if (!strcmp(what, "handle")) { if (!handle()) { printf("PICTURE SKIP (no Vulkan device that exports memory)\n"); return 0; } }
    else if (!strcmp(what, "gone")) gone();
    else if (!strcmp(what, "minimized")) minimized();
    else CHECK(0, "handle, gone or minimized");
    if (!fails) printf("PICTURE OK\n");
    return fails != 0;
}
