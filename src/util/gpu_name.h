#pragma once
/*
 * Canonical GPU adapter name lookup and PCI BDF sysfs parser shared by src/display.cpp
 * and src/devenum.cpp (implemented in src/display.cpp).
 *
 * Returns the host Vulkan driver's VkPhysicalDeviceProperties::deviceName (matching DXGI/DXVK
 * and VKD3D-Proton), cached in-process and per-boot/arch in <rt_dir>/vk-gpu-names-{64,32}
 * (fallback <prefix>/.titania-cache/vk-gpu-names-{64,32}), falling back to pci.ids (for PCI cards
 * without a matching Vulkan device) or "Microsoft Basic Display Adapter" (when no Vulkan device is
 * available).
 */
#include <stddef.h>
#include <stdint.h>
#include <string>

bool tt_drm_card_reachable(const std::string &card, const std::string &dev_dir, long ven);

bool tt_parse_pci_bdf(const std::string &dev_dir, const char *real_path,
                      uint32_t &dom, uint32_t &bus, uint32_t &slot, uint32_t &func);

void tt_display_gpu_name(bool is_pci, bool has_bdf, uint32_t domain, uint32_t bus, uint32_t dev, uint32_t func,
                         uint16_t ven, uint16_t did, char *vname, size_t vn, char *dname, size_t dn);

/* Pure pci.ids lookup (no Vulkan probe) for non-GPU PCI devices such as NICs. */
void tt_pci_ids_names(uint16_t ven, uint16_t dev, char *vname, size_t vn, char *dname, size_t dn);
