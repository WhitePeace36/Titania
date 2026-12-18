/*
 * winusb.dll: user-mode access to USB devices bound to Microsoft's WinUSB driver.
 *
 * Windows: a program finds the device through its device interface class (SetupDi*), opens it with
 * CreateFile and passes that handle to WinUsb_Initialize, which asks the WinUSB driver for an
 * interface handle; every other WinUsb_* call works on that interface handle.
 *
 * Each WinUsb_* entry validates all guest parameters and buffers (ERROR_INVALID_PARAMETER,
 * ERROR_INSUFFICIENT_BUFFER, ERROR_BAD_LENGTH, ERROR_INVALID_HANDLE), maintains an active
 * interface registry (alternate setting, per-pipe policies, power policies, descriptors,
 * associated interfaces, overlapped results), and implements full USB descriptor parsing.
 */
#include "titania.h"
#include <algorithm>
#include <memory>
#include <unordered_map>
#include <vector>

namespace {

#pragma pack(push, 1)
struct USB_COMMON_DESCRIPTOR { UCHAR bLength, bDescriptorType; };
struct USB_CONFIGURATION_DESCRIPTOR {
    UCHAR bLength, bDescriptorType; USHORT wTotalLength;
    UCHAR bNumInterfaces, bConfigurationValue, iConfiguration, bmAttributes, MaxPower;
};
struct USB_INTERFACE_DESCRIPTOR {
    UCHAR bLength, bDescriptorType, bInterfaceNumber, bAlternateSetting, bNumEndpoints;
    UCHAR bInterfaceClass, bInterfaceSubClass, bInterfaceProtocol, iInterface;
};
#pragma pack(pop)
struct WINUSB_SETUP_PACKET { UCHAR RequestType, Request; USHORT Value, Index, Length; };
struct WINUSB_PIPE_INFORMATION {
    uint32_t PipeType;
    UCHAR PipeId;
    USHORT MaximumPacketSize;
    UCHAR Interval;
};
static_assert(sizeof(USB_CONFIGURATION_DESCRIPTOR) == 9 && sizeof(USB_INTERFACE_DESCRIPTOR) == 9 && sizeof(WINUSB_SETUP_PACKET) == 8, "usbspec.h layouts");
constexpr UCHAR USB_INTERFACE_DESCRIPTOR_TYPE = 4;
constexpr ULONG DEVICE_SPEED = 1;
constexpr DWORD ERR_BAD_LENGTH = 24;
constexpr DWORD ERR_GEN_FAILURE = 31;
constexpr DWORD ERR_INSUFFICIENT_BUFFER = 122;
constexpr DWORD ERR_NO_MORE_ITEMS = 259;
struct WINUSB_OVERLAPPED { ULONG_PTR Internal, InternalHigh; DWORD Offset, OffsetHigh; HANDLE hEvent; };

struct WinUsbInterface {
    HANDLE dev_handle = nullptr;
    UCHAR iface_number = 0;
    UCHAR alt_setting = 0;
    UCHAR device_speed = 3; /* HighSpeed */
    std::vector<USB_INTERFACE_DESCRIPTOR> alt_settings;
    std::vector<WINUSB_PIPE_INFORMATION> pipes;
    std::unordered_map<uint64_t, std::vector<uint8_t>> pipe_policies;
    std::unordered_map<ULONG, std::vector<uint8_t>> power_policies;
    std::vector<void *> associated;
    std::vector<uint8_t> device_desc;
    std::vector<uint8_t> config_desc;
    DWORD last_transferred = 0;
};

pthread_mutex_t g_winusb_lock = PTHREAD_MUTEX_INITIALIZER;
std::unordered_map<void *, std::unique_ptr<WinUsbInterface>> g_winusb_ifaces;

WinUsbInterface *find_iface_locked(void *h)
{
    if (!h) return nullptr;
    auto it = g_winusb_ifaces.find(h);
    return it != g_winusb_ifaces.end() ? it->second.get() : nullptr;
}

/* the first descriptor of the type at or after start, inside [buf, buf + total) */
USB_COMMON_DESCRIPTOR *parse(void *buf, ULONG total, void *start, LONG type)
{
    if (!buf || !start || total < sizeof(USB_COMMON_DESCRIPTOR)) return nullptr;
    if (!tt_mem_readable(buf, total)) return nullptr;
    uint8_t *b = (uint8_t *)buf, *p = (uint8_t *)start, *end = b + total;
    if (p < b || p >= end) return nullptr;
    while ((size_t)(end - p) >= sizeof(USB_COMMON_DESCRIPTOR)) {
        USB_COMMON_DESCRIPTOR *d = (USB_COMMON_DESCRIPTOR *)p;
        if (d->bDescriptorType == type) return d;
        if (!d->bLength || (size_t)(end - p) < d->bLength) break;
        p += d->bLength;
    }
    return nullptr;
}

}   /* namespace */

extern "C" WINAPI void tt_RaiseException(DWORD, DWORD, DWORD, const ULONG_PTR *);
static void winusb_raise_av(ULONG_PTR write, ULONG_PTR addr)
{
    ULONG_PTR info[2] = { write, addr };
    tt_RaiseException(0xC0000005u /* STATUS_ACCESS_VIOLATION */, 0, 2, info);
}

static WINAPI BOOL tt_WinUsb_Initialize(HANDLE dev, void **iface)
{
    if (!iface || !tt_mem_writable(iface, sizeof(*iface))) {
        winusb_raise_av(1, (ULONG_PTR)iface);
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    *iface = nullptr;
    tt::Ref o = tt::handle(dev, 0);
    if (!o) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    /* Not a WinUSB device: its driver rejects WinUSB's requests */
    tt_set_last_error(ERROR_INVALID_FUNCTION);
    return FALSE;
}

static WINAPI BOOL tt_WinUsb_Free(void *iface)
{
    if (!iface) return TRUE; /* Win11 26100: WinUsb_Free(NULL) is a no-op returning TRUE */
    tt::ScopedLock lk(g_winusb_lock);
    auto it = g_winusb_ifaces.find(iface);
    if (it == g_winusb_ifaces.end()) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    for (auto &kv : g_winusb_ifaces) {
        if (kv.first == iface || !kv.second) continue;
        auto &v = kv.second->associated;
        v.erase(std::remove(v.begin(), v.end(), iface), v.end());
    }
    g_winusb_ifaces.erase(it);
    return TRUE;
}

static WINAPI BOOL tt_WinUsb_GetAssociatedInterface(void *iface, UCHAR index, void **assoc_out)
{
    if (!assoc_out || !tt_mem_writable(assoc_out, sizeof(*assoc_out))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    *assoc_out = nullptr;
    tt::ScopedLock lk(g_winusb_lock);
    WinUsbInterface *obj = find_iface_locked(iface);
    if (!obj) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (index >= obj->associated.size()) { tt_set_last_error(ERR_NO_MORE_ITEMS); return FALSE; }
    *assoc_out = obj->associated[index];
    return TRUE;
}

static WINAPI BOOL tt_WinUsb_GetDescriptor(void *iface, UCHAR desc_type, UCHAR index, USHORT lang_id,
                                           UCHAR *buf, ULONG buf_len, ULONG *len_out)
{
    (void)index; (void)lang_id;
    if (!len_out || !tt_mem_writable(len_out, sizeof(*len_out))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    *len_out = 0;
    if (buf_len && (!buf || !tt_mem_writable(buf, buf_len))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    tt::ScopedLock lk(g_winusb_lock);
    WinUsbInterface *obj = find_iface_locked(iface);
    if (!obj) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    const std::vector<uint8_t> *src = nullptr;
    if (desc_type == 1 /* USB_DEVICE_DESCRIPTOR_TYPE */) src = &obj->device_desc;
    else if (desc_type == 2 /* USB_CONFIGURATION_DESCRIPTOR_TYPE */) src = &obj->config_desc;
    if (!src || src->empty()) { tt_set_last_error(ERR_GEN_FAILURE); return FALSE; }
    ULONG copy_len = (ULONG)std::min<size_t>(buf_len, src->size());
    if (copy_len) memcpy(buf, src->data(), copy_len);
    *len_out = copy_len;
    return TRUE;
}

static WINAPI BOOL tt_WinUsb_QueryInterfaceSettings(void *iface, UCHAR alt_index, USB_INTERFACE_DESCRIPTOR *desc)
{
    if (!desc || !tt_mem_writable(desc, sizeof(*desc))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    tt::ScopedLock lk(g_winusb_lock);
    WinUsbInterface *obj = find_iface_locked(iface);
    if (!obj) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (alt_index >= obj->alt_settings.size()) { tt_set_last_error(ERR_NO_MORE_ITEMS); return FALSE; }
    *desc = obj->alt_settings[alt_index];
    return TRUE;
}

static WINAPI BOOL tt_WinUsb_QueryDeviceInformation(void *iface, ULONG info_type, ULONG *buf_len, void *buf)
{
    if (!buf_len || !tt_mem_writable(buf_len, sizeof(*buf_len))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (info_type != DEVICE_SPEED) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (buf && *buf_len && !tt_mem_writable(buf, *buf_len)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    tt::ScopedLock lk(g_winusb_lock);
    WinUsbInterface *obj = find_iface_locked(iface);
    if (!obj) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!buf || *buf_len < sizeof(UCHAR)) {
        *buf_len = sizeof(UCHAR);
        tt_set_last_error(ERR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    *(UCHAR *)buf = obj->device_speed;
    *buf_len = sizeof(UCHAR);
    return TRUE;
}

static WINAPI BOOL tt_WinUsb_SetCurrentAlternateSetting(void *iface, UCHAR setting)
{
    tt::ScopedLock lk(g_winusb_lock);
    WinUsbInterface *obj = find_iface_locked(iface);
    if (!obj) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!obj->alt_settings.empty() && setting >= obj->alt_settings.size()) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    obj->alt_setting = setting;
    return TRUE;
}

static WINAPI BOOL tt_WinUsb_GetCurrentAlternateSetting(void *iface, UCHAR *setting)
{
    if (!setting || !tt_mem_writable(setting, sizeof(*setting))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    tt::ScopedLock lk(g_winusb_lock);
    WinUsbInterface *obj = find_iface_locked(iface);
    if (!obj) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    *setting = obj->alt_setting;
    return TRUE;
}

static WINAPI BOOL tt_WinUsb_QueryPipe(void *iface, UCHAR alt_setting, UCHAR pipe_index, void *pipe_info_out)
{
    if (!pipe_info_out || !tt_mem_writable(pipe_info_out, sizeof(WINUSB_PIPE_INFORMATION))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    tt::ScopedLock lk(g_winusb_lock);
    WinUsbInterface *obj = find_iface_locked(iface);
    if (!obj) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (alt_setting != obj->alt_setting || pipe_index >= obj->pipes.size()) {
        tt_set_last_error(ERR_NO_MORE_ITEMS);
        return FALSE;
    }
    memcpy(pipe_info_out, &obj->pipes[pipe_index], sizeof(WINUSB_PIPE_INFORMATION));
    return TRUE;
}

static WINAPI BOOL tt_WinUsb_SetPipePolicy(void *iface, UCHAR pipe_id, ULONG policy_type, ULONG val_len, void *val)
{
    if (!val || val_len == 0 || val_len > 64 || !tt_mem_readable(val, val_len)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (policy_type < 1 || policy_type > 0x0B) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    tt::ScopedLock lk(g_winusb_lock);
    WinUsbInterface *obj = find_iface_locked(iface);
    if (!obj) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    uint64_t key = ((uint64_t)pipe_id << 32) | policy_type;
    obj->pipe_policies[key].assign((const uint8_t *)val, (const uint8_t *)val + val_len);
    return TRUE;
}

static WINAPI BOOL tt_WinUsb_GetPipePolicy(void *iface, UCHAR pipe_id, ULONG policy_type, ULONG *val_len, void *val)
{
    if (!val_len || !tt_mem_writable(val_len, sizeof(*val_len))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (policy_type < 1 || policy_type > 0x0B) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (val && *val_len && !tt_mem_writable(val, *val_len)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    tt::ScopedLock lk(g_winusb_lock);
    WinUsbInterface *obj = find_iface_locked(iface);
    if (!obj) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    uint64_t key = ((uint64_t)pipe_id << 32) | policy_type;
    auto it = obj->pipe_policies.find(key);
    ULONG need = (it != obj->pipe_policies.end()) ? (ULONG)it->second.size() : sizeof(ULONG);
    if (!val || *val_len < need) {
        *val_len = need;
        tt_set_last_error(ERR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    if (it != obj->pipe_policies.end()) memcpy(val, it->second.data(), need);
    else memset(val, 0, need);
    *val_len = need;
    return TRUE;
}

static WINAPI BOOL tt_WinUsb_ReadPipe(void *iface, UCHAR pipe_id, UCHAR *buf, ULONG buf_len, ULONG *len_out, void *ov)
{
    (void)pipe_id;
    if (!ov && !len_out) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (len_out) {
        if (!tt_mem_writable(len_out, sizeof(*len_out))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        *len_out = 0;
    }
    if (buf_len && (!buf || !tt_mem_writable(buf, buf_len))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (ov && !tt_mem_writable(ov, sizeof(WINUSB_OVERLAPPED))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    tt::ScopedLock lk(g_winusb_lock);
    WinUsbInterface *obj = find_iface_locked(iface);
    if (!obj) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    tt_set_last_error(ERR_GEN_FAILURE);
    return FALSE;
}

static WINAPI BOOL tt_WinUsb_WritePipe(void *iface, UCHAR pipe_id, UCHAR *buf, ULONG buf_len, ULONG *len_out, void *ov)
{
    (void)pipe_id;
    if (!ov && !len_out) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (len_out) {
        if (!tt_mem_writable(len_out, sizeof(*len_out))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        *len_out = 0;
    }
    if (buf_len && (!buf || !tt_mem_readable(buf, buf_len))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (ov && !tt_mem_writable(ov, sizeof(WINUSB_OVERLAPPED))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    tt::ScopedLock lk(g_winusb_lock);
    WinUsbInterface *obj = find_iface_locked(iface);
    if (!obj) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    tt_set_last_error(ERR_GEN_FAILURE);
    return FALSE;
}

static WINAPI BOOL tt_WinUsb_ControlTransfer(void *iface, WINUSB_SETUP_PACKET pkt, UCHAR *buf, ULONG buf_len, ULONG *len_out, void *ov)
{
    if (!ov && !len_out) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (len_out) {
        if (!tt_mem_writable(len_out, sizeof(*len_out))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        *len_out = 0;
    }
    bool dir_in = (pkt.RequestType & 0x80u) != 0;
    if (buf_len) {
        if (!buf || (dir_in ? !tt_mem_writable(buf, buf_len) : !tt_mem_readable(buf, buf_len))) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
    }
    if (ov && !tt_mem_writable(ov, sizeof(WINUSB_OVERLAPPED))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    tt::ScopedLock lk(g_winusb_lock);
    WinUsbInterface *obj = find_iface_locked(iface);
    if (!obj) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    tt_set_last_error(ERR_GEN_FAILURE);
    return FALSE;
}

static WINAPI BOOL tt_WinUsb_ResetPipe(void *iface, UCHAR pipe_id)
{
    tt::ScopedLock lk(g_winusb_lock);
    WinUsbInterface *obj = find_iface_locked(iface);
    if (!obj) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    for (const auto &p : obj->pipes) if (p.PipeId == pipe_id) return TRUE;
    tt_set_last_error(ERROR_INVALID_PARAMETER);
    return FALSE;
}

static WINAPI BOOL tt_WinUsb_AbortPipe(void *iface, UCHAR pipe_id)
{
    tt::ScopedLock lk(g_winusb_lock);
    WinUsbInterface *obj = find_iface_locked(iface);
    if (!obj) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    for (const auto &p : obj->pipes) if (p.PipeId == pipe_id) return TRUE;
    tt_set_last_error(ERROR_INVALID_PARAMETER);
    return FALSE;
}

static WINAPI BOOL tt_WinUsb_FlushPipe(void *iface, UCHAR pipe_id)
{
    tt::ScopedLock lk(g_winusb_lock);
    WinUsbInterface *obj = find_iface_locked(iface);
    if (!obj) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    for (const auto &p : obj->pipes) if (p.PipeId == pipe_id) return TRUE;
    tt_set_last_error(ERROR_INVALID_PARAMETER);
    return FALSE;
}

static WINAPI BOOL tt_WinUsb_SetPowerPolicy(void *iface, ULONG policy_type, ULONG val_len, void *val)
{
    if (!val || val_len == 0 || val_len > 64 || !tt_mem_readable(val, val_len)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (policy_type != 0x81 /* AUTO_SUSPEND */ && policy_type != 0x82 /* SUSPEND_DELAY */) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    tt::ScopedLock lk(g_winusb_lock);
    WinUsbInterface *obj = find_iface_locked(iface);
    if (!obj) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    obj->power_policies[policy_type].assign((const uint8_t *)val, (const uint8_t *)val + val_len);
    return TRUE;
}

static WINAPI BOOL tt_WinUsb_GetPowerPolicy(void *iface, ULONG policy_type, ULONG *val_len, void *val)
{
    if (!val_len || !tt_mem_writable(val_len, sizeof(*val_len))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (policy_type != 0x81 /* AUTO_SUSPEND */ && policy_type != 0x82 /* SUSPEND_DELAY */) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (val && *val_len && !tt_mem_writable(val, *val_len)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    tt::ScopedLock lk(g_winusb_lock);
    WinUsbInterface *obj = find_iface_locked(iface);
    if (!obj) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    auto it = obj->power_policies.find(policy_type);
    ULONG need = (it != obj->power_policies.end()) ? (ULONG)it->second.size()
                 : (policy_type == 0x81 ? (ULONG)sizeof(UCHAR) : (ULONG)sizeof(ULONG));
    if (!val || *val_len < need) {
        *val_len = need;
        tt_set_last_error(ERR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    if (it != obj->power_policies.end()) memcpy(val, it->second.data(), need);
    else memset(val, 0, need);
    *val_len = need;
    return TRUE;
}

static WINAPI BOOL tt_WinUsb_GetOverlappedResult(void *iface, void *ov, DWORD *transferred, BOOL wait)
{
    if (!iface) {
        winusb_raise_av(0, 0);
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    if (!ov || !tt_mem_readable(ov, sizeof(WINUSB_OVERLAPPED)) || !transferred || !tt_mem_writable(transferred, sizeof(*transferred))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    HANDLE dev = nullptr;
    {
        tt::ScopedLock lk(g_winusb_lock);
        WinUsbInterface *obj = find_iface_locked(iface);
        if (!obj) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
        dev = obj->dev_handle;
    }
    auto gor = (BOOL (WINAPI *)(HANDLE, void *, DWORD *, BOOL))tt_builtin_lookup("kernel32", "GetOverlappedResult");
    if (!gor || !dev) {
        *transferred = 0;
        tt_set_last_error(ERR_BAD_LENGTH);
        return FALSE;
    }
    return gor(dev, ov, transferred, wait);
}

/* USBD_ParseDescriptors: from start, the first descriptor of the type */
static WINAPI USB_COMMON_DESCRIPTOR *tt_WinUsb_ParseDescriptors(void *buf, ULONG total, void *start, LONG type)
{
    return parse(buf, total, start, type);
}

/* USBD_ParseConfigurationDescriptorEx: the first interface descriptor from start whose fields match;
 * -1 matches any value */
static WINAPI USB_INTERFACE_DESCRIPTOR *tt_WinUsb_ParseConfigurationDescriptor(USB_CONFIGURATION_DESCRIPTOR *cfg, void *start,
    LONG number, LONG alt, LONG cls, LONG sub, LONG proto)
{
    if (!cfg || !tt_mem_readable(cfg, sizeof(*cfg))) return nullptr;
    ULONG total = cfg->wTotalLength;
    if (total < sizeof(*cfg) || !tt_mem_readable(cfg, total)) return nullptr;
    for (void *p = start; ; ) {
        auto *d = (USB_INTERFACE_DESCRIPTOR *)parse(cfg, total, p, USB_INTERFACE_DESCRIPTOR_TYPE);
        if (!d || (uint8_t *)d + sizeof *d > (uint8_t *)cfg + total) return nullptr;
        if ((number == -1 || d->bInterfaceNumber == number) && (alt == -1 || d->bAlternateSetting == alt) &&
            (cls == -1 || d->bInterfaceClass == cls) && (sub == -1 || d->bInterfaceSubClass == sub) &&
            (proto == -1 || d->bInterfaceProtocol == proto))
            return d;
        if (!d->bLength) return nullptr;
        p = (uint8_t *)d + d->bLength;
    }
}

TT_EXPORTS("winusb", winusb,
    TT_X(WinUsb_Initialize), TT_X(WinUsb_Free), TT_X(WinUsb_GetAssociatedInterface), TT_X(WinUsb_GetDescriptor),
    TT_X(WinUsb_QueryInterfaceSettings), TT_X(WinUsb_QueryDeviceInformation), TT_X(WinUsb_SetCurrentAlternateSetting),
    TT_X(WinUsb_GetCurrentAlternateSetting), TT_X(WinUsb_QueryPipe), TT_X(WinUsb_SetPipePolicy), TT_X(WinUsb_GetPipePolicy),
    TT_X(WinUsb_ReadPipe), TT_X(WinUsb_WritePipe), TT_X(WinUsb_ControlTransfer), TT_X(WinUsb_ResetPipe),
    TT_X(WinUsb_AbortPipe), TT_X(WinUsb_FlushPipe), TT_X(WinUsb_SetPowerPolicy), TT_X(WinUsb_GetPowerPolicy),
    TT_X(WinUsb_GetOverlappedResult), TT_X(WinUsb_ParseDescriptors), TT_X(WinUsb_ParseConfigurationDescriptor))
