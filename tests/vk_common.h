#define VK_USE_PLATFORM_WIN32_KHR
#define VK_NO_PROTOTYPES
#include <windows.h>
#include <vulkan/vulkan.h>
static PFN_vkGetInstanceProcAddr gipa;
#define LOAD(i, f) PFN_##f f = (PFN_##f)gipa(i, #f)
static int vk_init(void) {
    HMODULE m = LoadLibraryA("winevulkan.dll"); if (!m) m = LoadLibraryA("vulkan-1.dll");   /* same order as DXVK */
    if (!m) { printf("no vulkan dll\n"); return 0; }
    gipa = (PFN_vkGetInstanceProcAddr)GetProcAddress(m, "vkGetInstanceProcAddr");
    return gipa != NULL;
}
