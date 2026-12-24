#pragma once
/* The gamma ramp on the images of a swapchain, at the present (vk_gamma.cpp) */
#include "gamma.h"
#include <vulkan/vulkan.h>
#include <vector>
struct vk_queue_family { uint32_t index, count; };
struct vk_gamma;
constexpr VkImageUsageFlags VK_GAMMA_USAGE = VK_IMAGE_USAGE_INPUT_ATTACHMENT_BIT | VK_IMAGE_USAGE_COLOR_ATTACHMENT_BIT;
static inline bool vk_gamma_takes(const VkSwapchainCreateInfoKHR *ci)   /* HDR is left alone */
{
    return ci->imageColorSpace == VK_COLOR_SPACE_SRGB_NONLINEAR_KHR && ci->imageArrayLayers == 1 && !(ci->flags & VK_SWAPCHAIN_CREATE_PROTECTED_BIT_KHR) &&
           ci->presentMode != VK_PRESENT_MODE_SHARED_DEMAND_REFRESH_KHR && ci->presentMode != VK_PRESENT_MODE_SHARED_CONTINUOUS_REFRESH_KHR;
}
/* for a swapchain made with VK_GAMMA_USAGE; families: those of the device that can draw. Makes no Vulkan object yet */
vk_gamma *vk_gamma_new(VkDevice dev, PFN_vkGetDeviceProcAddr gdpa, const VkPhysicalDeviceMemoryProperties &mem, std::vector<vk_queue_family> families,
                       const VkSwapchainCreateInfoKHR *ci, VkSwapchainKHR sc);
/* the image through the ramp of now, after `waits`; *done is what its present waits for. false: nothing was submitted */
bool vk_gamma_draw(vk_gamma *g, VkQueue q, uint32_t image, uint32_t nwaits, const VkSemaphore *waits, VkSemaphore *done);
void vk_gamma_ref(vk_gamma *g);
void vk_gamma_unref(vk_gamma *g);
/* retires GPU objects synchronously under lock, then drops the caller's ref */
void vk_gamma_free(vk_gamma *g);
