/*
 * Canonical display adapter Control\Video\{<guid>} identity helper.
 *
 * Shared by user32_display (EnumDisplayDevicesW DeviceKey), d3dkmt
 * (KMTQAITYPE_QUERY_ADAPTER_UNIQUE_GUID), registry (HARDWARE\DEVICEMAP\VIDEO and
 * Control\Video\{<guid>}\0000), and dxdiagn (szKeyDeviceKey) so every API and
 * registry key names the display adapter with the exact same GUID.
 */
#pragma once
#include <stdint.h>
#include <stdio.h>
#include <string>

inline constexpr uint32_t TT_DISPLAY_FALLBACK_HASH = 0x54540001u;
inline constexpr uint16_t TT_DISPLAY_FALLBACK_VEN  = 0x1414u;
inline constexpr uint16_t TT_DISPLAY_FALLBACK_DEV  = 0x008Cu;

/* 32-bit FNV-1a over the resolved sysfs device path (matches src/display.cpp fnv()). */
static inline uint32_t tt_display_sysfs_hash(const char *path)
{
    uint32_t h = 2166136261u;
    if (path) {
        for (const unsigned char *p = (const unsigned char *)path; *p; p++)
            h = (h ^ *p) * 16777619u;
    }
    return h;
}

static inline size_t tt_display_video_guid_fmt(char *buf, size_t cap,
    uint32_t hash, uint16_t ven, uint16_t dev, uint16_t sven, uint16_t sdev, uint8_t rev)
{
    if (!buf || !cap) return 0;
    int n = snprintf(buf, cap, "{%08X-%04X-%04X-%04X-%04X%08X}",
                     hash, (unsigned)ven, (unsigned)dev, 0x5454u,
                     (unsigned)sven, ((unsigned)sdev << 16) | (unsigned)rev);
    return n > 0 ? ((size_t)n < cap ? (size_t)n : cap - 1) : 0;
}

static inline std::string tt_display_video_guid_str(
    uint32_t hash, uint16_t ven, uint16_t dev, uint16_t sven, uint16_t sdev, uint8_t rev)
{
    char buf[40];
    tt_display_video_guid_fmt(buf, sizeof buf, hash, ven, dev, sven, sdev, rev);
    return buf;
}
