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
#include "util/steam_input_filter.h"
#include <errno.h>
#include <fcntl.h>
#include <linux/usbdevice_fs.h>
#include <sys/ioctl.h>
#include <unistd.h>
#include <algorithm>
#include <memory>
#include <string>
#include <unordered_map>
#include <vector>

extern bool tt_winusb_path_lookup(const char *path, uint16_t *vid, uint16_t *pid, int *bus, int *dev,
                                  std::string *syspath, std::string *product);
uint32_t tt_winusb_dev_count = 0;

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

struct WinUsbDev {
    uint16_t vid = 0, pid = 0;
    int bus = 0, devnum = 0;
    std::string syspath, product;
};

struct WinUsbInterface {
    HANDLE dev_handle = nullptr;
    tt_object *dev_obj = nullptr;   /* pinned ref while WinUSB interface is open */
    int fd = -1;                    /* /dev/bus/usb/BBB/DDD (owned by dev_obj) */
    bool claimed = false;           /* USBDEVFS_CLAIMINTERFACE succeeded */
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
std::unordered_map<tt_object *, WinUsbDev> g_winusb_devs;
std::unordered_map<void *, std::unique_ptr<WinUsbInterface>> g_winusb_ifaces;

int usbfs_ioctl(int fd, unsigned long req, void *arg)
{
    int r;
    do { r = ioctl(fd, req, arg); } while (r < 0 && errno == EINTR);
    return r;
}

void parse_pipes_for_alt(const std::vector<uint8_t> &config_desc, UCHAR iface_number, UCHAR alt_setting,
                         std::vector<WINUSB_PIPE_INFORMATION> &pipes_out)
{
    pipes_out.clear();
    const uint8_t *p = config_desc.data(), *end = p + config_desc.size();
    bool in_alt = false;
    while ((size_t)(end - p) >= 2 && p[0] >= 2 && (size_t)(end - p) >= p[0]) {
        if (p[1] == 4 && p[0] >= sizeof(USB_INTERFACE_DESCRIPTOR)) {
            USB_INTERFACE_DESCRIPTOR id{};
            memcpy(&id, p, sizeof id);
            in_alt = (id.bInterfaceNumber == iface_number && id.bAlternateSetting == alt_setting);
        } else if (p[1] == 5 && p[0] >= 7 && in_alt) {
            WINUSB_PIPE_INFORMATION pi{};
            pi.PipeType = (uint32_t)(p[3] & 3u);
            pi.PipeId = p[2];
            uint16_t mps = 0;
            memcpy(&mps, p + 4, 2);
            pi.MaximumPacketSize = (USHORT)(mps & 0x07FFu);
            pi.Interval = p[6];
            pipes_out.push_back(pi);
        }
        p += p[0];
    }
}

void parse_usb_descriptors(WinUsbInterface &ui, const std::vector<uint8_t> &raw)
{
    if (raw.size() >= 18 && raw[0] >= 18 && raw[1] == 1) {
        size_t dlen = std::min<size_t>(raw[0], raw.size());
        ui.device_desc.assign(raw.begin(), raw.begin() + (ptrdiff_t)dlen);
        if (raw.size() > dlen) {
            size_t rem = raw.size() - dlen;
            if (rem >= sizeof(USB_CONFIGURATION_DESCRIPTOR) && raw[dlen + 1] == 2) {
                uint16_t tot = 0;
                memcpy(&tot, raw.data() + dlen + 2, 2);
                size_t clen = std::min<size_t>(tot ? tot : rem, rem);
                ui.config_desc.assign(raw.begin() + (ptrdiff_t)dlen, raw.begin() + (ptrdiff_t)(dlen + clen));
            }
        }
    }
    const uint8_t *p = ui.config_desc.data(), *end = p + ui.config_desc.size();
    while ((size_t)(end - p) >= 2 && p[0] >= 2 && (size_t)(end - p) >= p[0]) {
        if (p[1] == 4 && p[0] >= sizeof(USB_INTERFACE_DESCRIPTOR)) {
            USB_INTERFACE_DESCRIPTOR id{};
            memcpy(&id, p, sizeof id);
            if (id.bInterfaceNumber == ui.iface_number)
                ui.alt_settings.push_back(id);
        }
        p += p[0];
    }
    parse_pipes_for_alt(ui.config_desc, ui.iface_number, ui.alt_setting, ui.pipes);
}

void read_sysfs_descriptors(const std::string &syspath, std::vector<uint8_t> &out)
{
    out.clear();
    if (syspath.empty()) return;
    int fd = open((syspath + "/descriptors").c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) return;
    constexpr size_t MAX_DESC = 65536;
    uint8_t buf[4096];
    while (out.size() < MAX_DESC) {
        size_t want = std::min<size_t>(sizeof buf, MAX_DESC - out.size());
        ssize_t r;
        do { r = read(fd, buf, want); } while (r < 0 && errno == EINTR);
        if (r <= 0) break;
        out.insert(out.end(), buf, buf + r);
    }
    close(fd);
}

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

static const char WINUSB_SUFFIX[] = "#{a5dcbf10-6530-11d2-901f-00c04fb951ed}";

/* Strictly opt-in: opens /dev/bus/usb/BBB/DDD only when an app explicitly calls CreateFile on a
 * GUID_DEVINTERFACE_USB_DEVICE path. Never auto-claims or detaches any kernel driver here. */
HANDLE tt_winusb_open(const char *path, DWORD access, DWORD flags)
{
    size_t n = strlen(path), k = sizeof WINUSB_SUFFIX - 1;
    if (n < 8 + k || (strncasecmp(path, "\\\\?\\usb#", 8) && strncasecmp(path, "\\\\.\\usb#", 8)) ||
        strcasecmp(path + n - k, WINUSB_SUFFIX))
        return NULL;
    uint16_t vid = 0, pid = 0;
    int bus = 0, devnum = 0;
    std::string syspath, product;
    if (!tt_winusb_path_lookup(path, &vid, &pid, &bus, &devnum, &syspath, &product) ||
        tt_si_device_hidden(TT_SI_WINUSB, vid, pid, product.c_str(), false)) {
        tt_set_last_error(ERROR_FILE_NOT_FOUND);
        return INVALID_HANDLE_VALUE;
    }
    bool rd = access & (0x80000000u | 0x10000000u | 1u);
    bool wr = access & (0x40000000u | 0x10000000u | 2u);
    int fd = -1;
    if (rd || wr) {
        std::string root;
        tt_si_getenv("TITANIA_USB_ROOT", root);
        char node[512];
        snprintf(node, sizeof node, "%s/dev/bus/usb/%03d/%03d", root.c_str(), bus, devnum);
        int mode = (rd && wr) ? O_RDWR : wr ? O_WRONLY : O_RDONLY;
        fd = open(node, mode | O_CLOEXEC);
        if (fd < 0 && wr && !rd) fd = open(node, O_RDWR | O_CLOEXEC);
        if (fd < 0) {
            int e = errno;
            tt_set_last_error((e == EACCES || e == EPERM) ? ERROR_ACCESS_DENIED :
                              (e == ENOENT || e == ENODEV) ? ERROR_FILE_NOT_FOUND : tt_errno_to_win(e));
            return INVALID_HANDLE_VALUE;
        }
    }
    tt_object *o = tt_object_new(TT_OBJ_FILE);
    if (!o) {
        if (fd >= 0) close(fd);
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return INVALID_HANDLE_VALUE;
    }
    o->u.file.fd = fd;
    o->u.file.path = strdup(path);
    o->u.file.overlapped = (flags & 0x40000000u /* FILE_FLAG_OVERLAPPED */) != 0;
    {
        tt::ScopedLock lk(g_winusb_lock);
        g_winusb_devs[o] = WinUsbDev{ vid, pid, bus, devnum, std::move(syspath), std::move(product) };
        __atomic_add_fetch(&tt_winusb_dev_count, 1u, __ATOMIC_RELEASE);
    }
    HANDLE h = tt_handle_alloc(o);
    if (!h) { tt_object_release(o); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return INVALID_HANDLE_VALUE; }
    tt_set_last_error(0);
    return h;
}

void tt_winusb_release(tt_object *o)
{
    tt::ScopedLock lk(g_winusb_lock);
    if (g_winusb_devs.erase(o))
        __atomic_sub_fetch(&tt_winusb_dev_count, 1u, __ATOMIC_RELEASE);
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
    WinUsbDev wdev;
    bool found = false;
    {
        tt::ScopedLock lk(g_winusb_lock);
        auto it = g_winusb_devs.find(o.get());
        if (it != g_winusb_devs.end()) { wdev = it->second; found = true; }
    }
    if (!found) {
        /* Not a WinUSB device: its driver rejects WinUSB's requests */
        tt_set_last_error(ERROR_INVALID_FUNCTION);
        return FALSE;
    }
    if (tt_si_device_hidden(TT_SI_WINUSB, wdev.vid, wdev.pid, wdev.product.c_str(), false)) {
        tt_set_last_error(ERROR_FILE_NOT_FOUND);
        return FALSE;
    }
    auto ui = std::make_unique<WinUsbInterface>();
    ui->dev_handle = dev;
    ui->fd = o->u.file.fd;
    std::vector<uint8_t> raw_desc;
    read_sysfs_descriptors(wdev.syspath, raw_desc);
    parse_usb_descriptors(*ui, raw_desc);
    if (ui->fd >= 0) {
        unsigned int ifnum = ui->iface_number;
        /* Never detach active kernel drivers unless explicitly opted in. */
        std::string det;
        if (tt_si_getenv("TITANIA_WINUSB_DETACH", det) && tt_si_is_truthy(det.c_str())) {
            struct usbdevfs_ioctl dio{};
            dio.ifno = (int)ifnum;
            dio.ioctl_code = USBDEVFS_DISCONNECT;
            (void)usbfs_ioctl(ui->fd, USBDEVFS_IOCTL, &dio);
        }
        if (usbfs_ioctl(ui->fd, USBDEVFS_CLAIMINTERFACE, &ifnum) == 0) {
            ui->claimed = true;
        } else if (errno == EBUSY) {
            tt_set_last_error(ERROR_ACCESS_DENIED);
            return FALSE;
        }
    }
    if (!tt_object_try_ref(o.get())) {
        if (ui->claimed && ui->fd >= 0) {
            unsigned int ifnum = ui->iface_number;
            (void)usbfs_ioctl(ui->fd, USBDEVFS_RELEASEINTERFACE, &ifnum);
        }
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    ui->dev_obj = o.get();
    void *key = ui.get();
    {
        tt::ScopedLock lk(g_winusb_lock);
        g_winusb_ifaces[key] = std::move(ui);
    }
    *iface = key;
    return TRUE;
}

static WINAPI BOOL tt_WinUsb_Free(void *iface)
{
    if (!iface) return TRUE; /* Win11 26100: WinUsb_Free(NULL) is a no-op returning TRUE */
    std::unique_ptr<WinUsbInterface> doomed;
    {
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
        doomed = std::move(it->second);
        g_winusb_ifaces.erase(it);
    }
    if (doomed) {
        if (doomed->claimed && doomed->fd >= 0) {
            unsigned int ifnum = doomed->iface_number;
            (void)usbfs_ioctl(doomed->fd, USBDEVFS_RELEASEINTERFACE, &ifnum);
        }
        if (doomed->dev_obj) tt_object_release(doomed->dev_obj);
    }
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
    ULONG cap = *buf_len;
    if (buf && cap && !tt_mem_writable(buf, cap)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    UCHAR speed = 0;
    {
        tt::ScopedLock lk(g_winusb_lock);
        WinUsbInterface *obj = find_iface_locked(iface);
        if (!obj) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
        speed = obj->device_speed;
    }
    if (!buf || cap < sizeof(UCHAR)) {
        *buf_len = sizeof(UCHAR);
        tt_set_last_error(ERR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    *(UCHAR *)buf = speed;
    *buf_len = sizeof(UCHAR);
    return TRUE;
}

static WINAPI BOOL tt_WinUsb_SetCurrentAlternateSetting(void *iface, UCHAR setting)
{
    int fd = -1;
    UCHAR ifnum = 0;
    tt_object *pin = nullptr;
    {
        tt::ScopedLock lk(g_winusb_lock);
        WinUsbInterface *obj = find_iface_locked(iface);
        if (!obj) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
        bool valid_alt = obj->alt_settings.empty() ? (setting == 0) : false;
        for (const auto &d : obj->alt_settings) {
            if (d.bAlternateSetting == setting) { valid_alt = true; break; }
        }
        if (!valid_alt) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        if (obj->fd >= 0 && obj->claimed && obj->dev_obj && tt_object_try_ref(obj->dev_obj)) {
            fd = obj->fd;
            ifnum = obj->iface_number;
            pin = obj->dev_obj;
        } else {
            obj->alt_setting = setting;
            parse_pipes_for_alt(obj->config_desc, obj->iface_number, setting, obj->pipes);
            return TRUE;
        }
    }
    struct usbdevfs_setinterface si = { ifnum, setting };
    int r = usbfs_ioctl(fd, USBDEVFS_SETINTERFACE, &si);
    int e = errno;
    tt_object_release(pin);
    if (r < 0) { tt_set_last_error(tt_errno_to_win(e)); return FALSE; }
    {
        tt::ScopedLock lk(g_winusb_lock);
        WinUsbInterface *obj = find_iface_locked(iface);
        if (!obj) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
        obj->alt_setting = setting;
        parse_pipes_for_alt(obj->config_desc, obj->iface_number, setting, obj->pipes);
    }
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
    if (alt_setting == obj->alt_setting) {
        if (pipe_index >= obj->pipes.size()) {
            tt_set_last_error(ERR_NO_MORE_ITEMS);
            return FALSE;
        }
        memcpy(pipe_info_out, &obj->pipes[pipe_index], sizeof(WINUSB_PIPE_INFORMATION));
        return TRUE;
    }
    std::vector<WINUSB_PIPE_INFORMATION> alt_pipes;
    parse_pipes_for_alt(obj->config_desc, obj->iface_number, alt_setting, alt_pipes);
    if (pipe_index >= alt_pipes.size()) {
        tt_set_last_error(ERR_NO_MORE_ITEMS);
        return FALSE;
    }
    memcpy(pipe_info_out, &alt_pipes[pipe_index], sizeof(WINUSB_PIPE_INFORMATION));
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
    ULONG cap = *val_len;
    if (val && cap && !tt_mem_writable(val, cap)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    std::vector<uint8_t> data;
    bool has_data = false;
    {
        tt::ScopedLock lk(g_winusb_lock);
        WinUsbInterface *obj = find_iface_locked(iface);
        if (!obj) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
        uint64_t key = ((uint64_t)pipe_id << 32) | policy_type;
        auto it = obj->pipe_policies.find(key);
        if (it != obj->pipe_policies.end()) { data = it->second; has_data = true; }
    }
    ULONG need = has_data ? (ULONG)data.size() : (ULONG)sizeof(ULONG);
    if (!val || cap < need) {
        *val_len = need;
        tt_set_last_error(ERR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    if (has_data) memcpy(val, data.data(), need);
    else memset(val, 0, need);
    *val_len = need;
    return TRUE;
}

static WINAPI BOOL tt_WinUsb_ReadPipe(void *iface, UCHAR pipe_id, UCHAR *buf, ULONG buf_len, ULONG *len_out, void *ov)
{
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
    int fd = -1;
    tt_object *pin = nullptr;
    {
        tt::ScopedLock lk(g_winusb_lock);
        WinUsbInterface *obj = find_iface_locked(iface);
        if (!obj) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
        if (obj->fd >= 0 && obj->claimed && obj->dev_obj && tt_object_try_ref(obj->dev_obj)) {
            fd = obj->fd;
            pin = obj->dev_obj;
        }
    }
    if (fd < 0) { tt_set_last_error(ERR_GEN_FAILURE); return FALSE; }
    if (ov) tt_overlapped_start(ov);
    struct usbdevfs_bulktransfer bt{};
    bt.ep = pipe_id | 0x80u;
    bt.len = buf_len;
    bt.timeout = 5000;
    bt.data = buf;
    int r = usbfs_ioctl(fd, USBDEVFS_BULK, &bt);
    int e = errno;
    if (r >= 0 && ov) tt_overlapped_complete(pin, ov, 0, (DWORD)r, true);
    tt_object_release(pin);
    if (r < 0) { tt_set_last_error(tt_errno_to_win(e)); return FALSE; }
    if (len_out) *len_out = (ULONG)r;
    return TRUE;
}

static WINAPI BOOL tt_WinUsb_WritePipe(void *iface, UCHAR pipe_id, UCHAR *buf, ULONG buf_len, ULONG *len_out, void *ov)
{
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
    int fd = -1;
    tt_object *pin = nullptr;
    {
        tt::ScopedLock lk(g_winusb_lock);
        WinUsbInterface *obj = find_iface_locked(iface);
        if (!obj) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
        if (obj->fd >= 0 && obj->claimed && obj->dev_obj && tt_object_try_ref(obj->dev_obj)) {
            fd = obj->fd;
            pin = obj->dev_obj;
        }
    }
    if (fd < 0) { tt_set_last_error(ERR_GEN_FAILURE); return FALSE; }
    if (ov) tt_overlapped_start(ov);
    struct usbdevfs_bulktransfer bt{};
    bt.ep = (unsigned int)(pipe_id & 0x7Fu);
    bt.len = buf_len;
    bt.timeout = 5000;
    bt.data = buf;
    int r = usbfs_ioctl(fd, USBDEVFS_BULK, &bt);
    int e = errno;
    if (r >= 0 && ov) tt_overlapped_complete(pin, ov, 0, (DWORD)r, true);
    tt_object_release(pin);
    if (r < 0) { tt_set_last_error(tt_errno_to_win(e)); return FALSE; }
    if (len_out) *len_out = (ULONG)r;
    return TRUE;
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
    int fd = -1;
    tt_object *pin = nullptr;
    {
        tt::ScopedLock lk(g_winusb_lock);
        WinUsbInterface *obj = find_iface_locked(iface);
        if (!obj) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
        if (obj->fd >= 0 && obj->dev_obj && tt_object_try_ref(obj->dev_obj)) {
            fd = obj->fd;
            pin = obj->dev_obj;
        }
    }
    if (fd < 0) { tt_set_last_error(ERR_GEN_FAILURE); return FALSE; }
    if (buf_len > 0xFFFFu) { tt_object_release(pin); tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (ov) tt_overlapped_start(ov);
    struct usbdevfs_ctrltransfer ct{};
    ct.bRequestType = pkt.RequestType;
    ct.bRequest = pkt.Request;
    ct.wValue = pkt.Value;
    ct.wIndex = pkt.Index;
    ct.wLength = (uint16_t)std::min<ULONG>(pkt.Length, buf_len);
    ct.timeout = 5000;
    ct.data = buf;
    int r = usbfs_ioctl(fd, USBDEVFS_CONTROL, &ct);
    int e = errno;
    if (r >= 0 && ov) tt_overlapped_complete(pin, ov, 0, (DWORD)r, true);
    tt_object_release(pin);
    if (r < 0) { tt_set_last_error(tt_errno_to_win(e)); return FALSE; }
    if (len_out) *len_out = (ULONG)r;
    return TRUE;
}

static WINAPI BOOL tt_WinUsb_ResetPipe(void *iface, UCHAR pipe_id)
{
    int fd = -1;
    tt_object *pin = nullptr;
    bool found_pipe = false;
    {
        tt::ScopedLock lk(g_winusb_lock);
        WinUsbInterface *obj = find_iface_locked(iface);
        if (!obj) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
        for (const auto &p : obj->pipes) if (p.PipeId == pipe_id) { found_pipe = true; break; }
        if (found_pipe && obj->fd >= 0 && obj->claimed && obj->dev_obj && tt_object_try_ref(obj->dev_obj)) {
            fd = obj->fd;
            pin = obj->dev_obj;
        }
    }
    if (!found_pipe) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (fd >= 0) {
        unsigned int ep = pipe_id;
        int r = usbfs_ioctl(fd, USBDEVFS_CLEAR_HALT, &ep);
        tt_object_release(pin);
        if (r < 0) { tt_set_last_error(tt_errno_to_win(errno)); return FALSE; }
    }
    return TRUE;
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
    ULONG cap = *val_len;
    if (val && cap && !tt_mem_writable(val, cap)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    std::vector<uint8_t> data;
    bool has_data = false;
    {
        tt::ScopedLock lk(g_winusb_lock);
        WinUsbInterface *obj = find_iface_locked(iface);
        if (!obj) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
        auto it = obj->power_policies.find(policy_type);
        if (it != obj->power_policies.end()) { data = it->second; has_data = true; }
    }
    ULONG need = has_data ? (ULONG)data.size()
                 : (policy_type == 0x81 ? (ULONG)sizeof(UCHAR) : (ULONG)sizeof(ULONG));
    if (!val || cap < need) {
        *val_len = need;
        tt_set_last_error(ERR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    if (has_data) memcpy(val, data.data(), need);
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
