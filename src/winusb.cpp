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
#include "util/sysv_lock.h"
#define TT_CACHED_FN(dll, name) ({ static void *slot_ = nullptr; tt_cached_builtin(&slot_, "" dll, "" name); })
#include "util/completing.h"
#include "util/fd_io.h"
#include "util/guest_copy.h"
#include "util/io_closed.h"
#include "util/io_threads.h"
#include "util/known_wait.h"
#include "util/poll_eintr.h"
#include "util/steam_input_filter.h"
#include "util/try_alloc.h"
#include "util/try_shared.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/usbdevice_fs.h>
#include <poll.h>
#include <sys/eventfd.h>
#include <sys/ioctl.h>
#include <time.h>
#include <unistd.h>
#include <algorithm>
#include <memory>
#include <string>
#include <unordered_map>
#include <unordered_set>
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

struct WinUsbSyncResult {
    bool done = false;
    DWORD win_err = 0;
    ULONG bytes = 0;
};

struct WinUsbOp {
    uint64_t iface_id = 0;
    UCHAR pipe_id = 0;
    bool is_in = false, is_ctrl = false, cancelled = false, timed_out = false, discard_sent = false;
    uint64_t issuer = 0;
    uint64_t deadline_ns = 0;
    void *ov = nullptr;
    std::shared_ptr<WinUsbSyncResult> sync;
    UCHAR *guest_buf = nullptr;
    ULONG guest_len = 0;
    std::unique_ptr<uint8_t, decltype(&free)> data{ nullptr, &free };
    size_t data_len = 0;
    struct usbdevfs_urb urb{};
};

struct WinUsbAsync {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t cv = PTHREAD_COND_INITIALIZER;
    tt_completing completing;
    tt_object *dev_obj = nullptr;
    int fd = -1;
    int wake_fd = -1;
    uint32_t wake_kicked = 0;
    pthread_t reaper{};
    bool reaper_running = false, stop = false;
    std::vector<WinUsbOp *> ops;
    std::vector<WinUsbOp *> done;
    std::unordered_set<uint64_t> closed_ifaces;
    ~WinUsbAsync() {
        if (wake_fd >= 0) close(wake_fd);
        pthread_cond_destroy(&cv);
        pthread_mutex_destroy(&mu);
    }
};

struct WinUsbDev {
    uint16_t vid = 0, pid = 0;
    int bus = 0, devnum = 0;
    std::string syspath, product;
    std::shared_ptr<WinUsbAsync> async;
};

struct WinUsbInterface {
    uint64_t id = 0;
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

WinUsbInterface *find_iface_locked(void *h);

int usbfs_ioctl(int fd, unsigned long req, void *arg)
{
    int r;
    do { r = ioctl(fd, req, arg); } while (r < 0 && errno == EINTR);
    return r;
}

uint64_t winusb_mono_ns()
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

void wake_reaper(WinUsbAsync *a)
{
    if (a->wake_fd >= 0 && __atomic_exchange_n(&a->wake_kicked, 1u, __ATOMIC_SEQ_CST) == 0u) {
        uint64_t one = 1;
        ssize_t r;
        do { r = write(a->wake_fd, &one, sizeof one); } while (r < 0 && errno == EINTR);
    }
}

void complete_op_unlocked(WinUsbAsync *a, WinUsbOp *op)
{
    DWORD st = 0;
    DWORD win_err = 0;
    ULONG bytes = 0;
    if (op->cancelled) {
        st = 0xC0000120u; /* STATUS_CANCELLED */
        win_err = 995u; /* ERROR_OPERATION_ABORTED */
    } else if (op->timed_out && op->urb.status != 0) {
        st = 0xC00000B5u; /* STATUS_IO_TIMEOUT */
        win_err = 121u; /* ERROR_SEM_TIMEOUT */
    } else if (op->urb.status == 0) {
        int act = op->urb.actual_length;
        if (act < 0) act = 0;
        bytes = (ULONG)std::min<uint64_t>((uint64_t)act, (uint64_t)op->guest_len);
        if (op->is_in && bytes > 0) {
            size_t off = op->is_ctrl ? 8 : 0;
            if (off + bytes > op->data_len) bytes = op->data_len > off ? (ULONG)(op->data_len - off) : 0;
            if (bytes > 0 && (!op->data || !tt_poke_copy(op->guest_buf, op->data.get() + off, bytes))) {
                st = 0xC0000005u;
                win_err = ERROR_NOACCESS;
                bytes = 0;
            }
        }
    } else {
        int ue = op->urb.status < 0 ? -op->urb.status : op->urb.status;
        win_err = tt_errno_to_win(ue);
        if (ue == ENOENT || ue == ECONNRESET) st = 0xC0000120u;
        else if (ue == ETIMEDOUT) st = 0xC00000B5u;
        else if (ue == ENODEV || ue == ESHUTDOWN) st = 0xC000009Du;
        else st = 0xC0000001u;
    }
    if (op->sync) {
        op->sync->win_err = win_err;
        op->sync->bytes = bytes;
    } else {
        tt_overlapped_complete(a->dev_obj, op->ov, st, bytes, false);
    }
}

void complete_vec_locked(WinUsbAsync *a, std::vector<WinUsbOp *> &v)
{
    if (v.empty()) return;
    a->completing.begin();
    pthread_mutex_unlock(&a->mu);
    for (WinUsbOp *op : v) complete_op_unlocked(a, op);
    pthread_mutex_lock(&a->mu);
    for (WinUsbOp *op : v) {
        if (op->sync) op->sync->done = true;
        delete op;
    }
    a->completing.end(&a->cv);
    pthread_cond_broadcast(&a->cv);
}

void complete_one_locked(WinUsbAsync *a, WinUsbOp *op)
{
    a->completing.begin();
    pthread_mutex_unlock(&a->mu);
    complete_op_unlocked(a, op);
    pthread_mutex_lock(&a->mu);
    if (op->sync) op->sync->done = true;
    delete op;
    a->completing.end(&a->cv);
    pthread_cond_broadcast(&a->cv);
}

void complete_done_locked(WinUsbAsync *a)
{
    if (a->done.empty()) return;
    std::vector<WinUsbOp *> v;
    v.swap(a->done);
    complete_vec_locked(a, v);
}

void *winusb_reaper(void *arg)
{
    WinUsbAsync *a = (WinUsbAsync *)arg;
    tt_own_thread own_;
    pthread_mutex_lock(&a->mu);
    while (!a->stop || !a->ops.empty()) {
        __atomic_store_n(&a->wake_kicked, 0u, __ATOMIC_SEQ_CST);
        int poll_ms = -1;
        if (!a->ops.empty()) {
            uint64_t now = winusb_mono_ns();
            uint64_t soonest = 0;
            for (WinUsbOp *op : a->ops) {
                if (op->deadline_ns && !op->discard_sent) {
                    if (now >= op->deadline_ns) {
                        op->timed_out = true;
                        op->discard_sent = true;
                        (void)usbfs_ioctl(a->fd, USBDEVFS_DISCARDURB, &op->urb);
                    } else if (!soonest || op->deadline_ns < soonest) {
                        soonest = op->deadline_ns;
                    }
                }
            }
            if (soonest) {
                uint64_t rem = (soonest - now + 999999ull) / 1000000ull;
                poll_ms = rem > 60000ull ? 60000 : (int)rem;
            }
        }
        int ufd = a->fd, wfd = a->wake_fd;
        bool has_ops = !a->ops.empty();
        pthread_mutex_unlock(&a->mu);

        struct pollfd pfds[2] = {
            { wfd, POLLIN, 0 },
            { has_ops ? ufd : -1, POLLOUT, 0 }
        };
        (void)tt_poll_eintr(pfds, 2, poll_ms);
        if (pfds[0].revents & POLLIN) {
            uint64_t v = 0;
            while (tt_read_some_fd(wfd, &v, sizeof v) > 0) {}
        }

        pthread_mutex_lock(&a->mu);
        if (!a->ops.empty()) {
            for (;;) {
                struct usbdevfs_urb *reaped = nullptr;
                int r = usbfs_ioctl(a->fd, USBDEVFS_REAPURBNDELAY, &reaped);
                if (r == 0 && reaped) {
                    WinUsbOp *hit = (WinUsbOp *)reaped->usercontext;
                    for (size_t i = 0; i < a->ops.size(); i++) {
                        if (a->ops[i] == hit) {
                            a->ops[i] = a->ops.back();
                            a->ops.pop_back();
                            if (tt::try_vec_grow(a->done, a->done.size() + 1u))
                                a->done.push_back(hit);
                            else
                                complete_one_locked(a, hit);
                            break;
                        }
                    }
                    continue;
                }
                int e = errno;
                if (e == ENODEV || e == ESHUTDOWN || e == EBADF) {
                    std::vector<WinUsbOp *> failed;
                    failed.swap(a->ops);
                    for (WinUsbOp *op : failed) op->urb.status = -e;
                    complete_vec_locked(a, failed);
                }
                break;
            }
        }
        complete_done_locked(a);
    }
    complete_done_locked(a);
    pthread_mutex_unlock(&a->mu);
    return nullptr;
}

bool start_reaper_locked(WinUsbAsync *a)
{
    if (a->reaper_running) return true;
    if (a->stop) return false;
    if (a->wake_fd < 0) {
        a->wake_fd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
        if (a->wake_fd < 0) return false;
    }
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setstacksize(&attr, 64 << 10);
    a->reaper_running = (pthread_create(&a->reaper, &attr, winusb_reaper, a) == 0);
    pthread_attr_destroy(&attr);
    return a->reaper_running;
}

bool cancel_async_ops(WinUsbAsync *a, uint64_t iface_filter, int pipe_filter, void *ov_filter, tt_thread *only, bool mark_closed = false)
{
    auto matches = [&](const WinUsbOp *op) {
        if (iface_filter && op->iface_id != iface_filter) return false;
        if (pipe_filter >= 0 && op->pipe_id != (UCHAR)pipe_filter) return false;
        if (ov_filter && op->ov != ov_filter) return false;
        if (only && op->issuer != only->serial) return false;
        return true;
    };
    bool any = false;
    tt::SysvScopedLock lk(a->mu);
    if (mark_closed && iface_filter &&
        (a->closed_ifaces.count(iface_filter) || tt::try_hash_insert_probe(a->closed_ifaces)))
        a->closed_ifaces.insert(iface_filter);
    for (WinUsbOp *op : a->ops) {
        if (!matches(op)) continue;
        any = true;
        op->cancelled = true;
        if (!op->discard_sent) {
            op->discard_sent = true;
            (void)usbfs_ioctl(a->fd, USBDEVFS_DISCARDURB, &op->urb);
        }
    }
    if (any) wake_reaper(a);
    for (;;) {
        complete_done_locked(a);
        bool still_pending = false;
        for (const WinUsbOp *op : a->ops) {
            if (matches(op)) { still_pending = true; break; }
        }
        if (!still_pending && !a->completing.under_way) break;
        if (!a->reaper_running && !a->completing.under_way) break;
        if (tt_process_only_exiter()) break;
        tt_cond_wait_look(&a->cv, &a->mu);
    }
    return any;
}

ULONG lookup_pipe_timeout_locked(const WinUsbInterface *obj, UCHAR pipe_id, ULONG default_ms)
{
    uint64_t pkey = ((uint64_t)pipe_id << 32) | 3u /* PIPE_TRANSFER_TIMEOUT */;
    auto pit = obj->pipe_policies.find(pkey);
    if (pit != obj->pipe_policies.end() && pit->second.size() == sizeof(ULONG)) {
        ULONG ms = 0;
        memcpy(&ms, pit->second.data(), sizeof(ULONG));
        return ms;
    }
    return default_ms;
}

bool pipe_is_interrupt_locked(const WinUsbInterface *obj, UCHAR pipe_id)
{
    for (const auto &p : obj->pipes) {
        if (p.PipeId == pipe_id && p.PipeType == 3 /* UsbdPipeTypeInterrupt */) return true;
    }
    return false;
}

BOOL submit_sync_interrupt(void *iface, UCHAR pipe_id, bool is_in, UCHAR *buf, ULONG buf_len, ULONG *len_out)
{
    int fd = -1;
    tt_object *pin = nullptr;
    uint64_t iface_id = 0;
    ULONG timeout_ms = 5000;
    std::shared_ptr<WinUsbAsync> async;
    {
        tt::SysvScopedLock lk(g_winusb_lock);
        WinUsbInterface *obj = find_iface_locked(iface);
        if (!obj) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
        iface_id = obj->id;
        if (obj->fd >= 0 && obj->claimed && obj->dev_obj && tt_object_try_ref(obj->dev_obj)) {
            fd = obj->fd;
            pin = obj->dev_obj;
            timeout_ms = lookup_pipe_timeout_locked(obj, pipe_id, 5000);
            auto dit = g_winusb_devs.find(pin);
            if (dit != g_winusb_devs.end()) {
                if (!dit->second.async) {
                    auto na = tt::try_make_shared<WinUsbAsync>();
                    if (na) {
                        na->dev_obj = pin;
                        na->fd = fd;
                        dit->second.async = std::move(na);
                    }
                }
                async = dit->second.async;
            }
        }
    }
    if (fd < 0 || !async) {
        if (pin) tt_object_release(pin);
        tt_set_last_error(ERR_GEN_FAILURE);
        return FALSE;
    }
    if (buf_len > (ULONG)INT_MAX ||
        (buf_len > 0 && (!buf || (is_in ? !tt_mem_writable(buf, buf_len) : !tt_mem_readable(buf, buf_len))))) {
        tt_object_release(pin);
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    auto res = tt::try_make_shared<WinUsbSyncResult>();
    if (!res) { tt_object_release(pin); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    WinUsbOp *op = new (std::nothrow) WinUsbOp();
    if (!op) { tt_object_release(pin); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    op->iface_id = iface_id;
    op->pipe_id = pipe_id;
    op->is_in = is_in;
    op->sync = res;
    op->guest_buf = buf;
    op->guest_len = buf_len;
    op->issuer = tt_issuer();
    if (timeout_ms > 0) op->deadline_ns = winusb_mono_ns() + (uint64_t)timeout_ms * 1000000ull;
    if (buf_len > 0) {
        uint8_t *raw = (uint8_t *)malloc(buf_len);
        if (!raw) { delete op; tt_object_release(pin); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        op->data.reset(raw);
        op->data_len = buf_len;
        if (!is_in && !tt_peek_copy(raw, buf, buf_len)) {
            delete op; tt_object_release(pin); tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE;
        }
    }
    op->urb.type = USBDEVFS_URB_TYPE_INTERRUPT;
    op->urb.endpoint = pipe_id;
    op->urb.buffer = op->data.get();
    op->urb.buffer_length = (int)op->data_len;
    op->urb.usercontext = op;

    {
        tt::SysvScopedLock lk(async->mu);
        if (tt_io_closed(pin) || async->stop || async->closed_ifaces.count(iface_id)) {
            lk.unlock();
            delete op;
            tt_object_release(pin);
            tt_set_last_error(ERROR_INVALID_HANDLE);
            return FALSE;
        }
        if (!start_reaper_locked(async.get()) || !tt::try_vec_grow(async->ops, async->ops.size() + 1u)) {
            lk.unlock();
            delete op;
            tt_object_release(pin);
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        async->ops.push_back(op);
        int r = usbfs_ioctl(fd, USBDEVFS_SUBMITURB, &op->urb);
        int e = errno;
        if (r < 0) {
            for (size_t i = async->ops.size(); i-- > 0; ) {
                if (async->ops[i] == op) { async->ops[i] = async->ops.back(); async->ops.pop_back(); break; }
            }
            lk.unlock();
            delete op;
            tt_object_release(pin);
            tt_set_last_error(tt_errno_to_win(e));
            return FALSE;
        }
        wake_reaper(async.get());
        while (!res->done) {
            complete_done_locked(async.get());
            if (res->done) break;
            if (tt_process_only_exiter()) { res->win_err = 995 /* ERROR_OPERATION_ABORTED */; break; }
            tt_cond_wait_look(&async->cv, &async->mu);
        }
    }
    tt_object_release(pin);
    if (res->win_err) { tt_set_last_error(res->win_err); return FALSE; }
    if (len_out && !tt_poke(len_out, res->bytes)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    return TRUE;
}

BOOL submit_async(void *iface, UCHAR pipe_id, bool is_in, bool is_ctrl, const WINUSB_SETUP_PACKET *pkt,
                  UCHAR *buf, ULONG buf_len, void *ov)
{
    int fd = -1;
    tt_object *pin = nullptr;
    uint64_t iface_id = 0;
    unsigned char urb_type = is_ctrl ? USBDEVFS_URB_TYPE_CONTROL : USBDEVFS_URB_TYPE_BULK;
    ULONG timeout_ms = 0;
    std::shared_ptr<WinUsbAsync> async;
    {
        tt::SysvScopedLock lk(g_winusb_lock);
        WinUsbInterface *obj = find_iface_locked(iface);
        if (!obj) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
        iface_id = obj->id;
        if (obj->fd >= 0 && (is_ctrl || obj->claimed) && obj->dev_obj && tt_object_try_ref(obj->dev_obj)) {
            fd = obj->fd;
            pin = obj->dev_obj;
            if (!is_ctrl && pipe_is_interrupt_locked(obj, pipe_id))
                urb_type = USBDEVFS_URB_TYPE_INTERRUPT;
            timeout_ms = lookup_pipe_timeout_locked(obj, pipe_id, 0);
            auto dit = g_winusb_devs.find(pin);
            if (dit != g_winusb_devs.end()) {
                if (!dit->second.async) {
                    auto na = tt::try_make_shared<WinUsbAsync>();
                    if (na) {
                        na->dev_obj = pin;
                        na->fd = fd;
                        dit->second.async = std::move(na);
                    }
                }
                async = dit->second.async;
            }
        }
    }
    if (fd < 0 || !async) {
        if (pin) tt_object_release(pin);
        tt_set_last_error(ERR_GEN_FAILURE);
        return FALSE;
    }
    ULONG xfer_len = buf_len;
    if (is_ctrl) {
        if (buf_len > 0xFFFFu) { tt_object_release(pin); tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        xfer_len = std::min<ULONG>(pkt->Length, buf_len);
    } else if (xfer_len > (ULONG)INT_MAX) {
        tt_object_release(pin);
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (xfer_len > 0 && (!buf || (is_in ? !tt_mem_writable(buf, xfer_len) : !tt_mem_readable(buf, xfer_len)))) {
        tt_object_release(pin);
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    WinUsbOp *op = new (std::nothrow) WinUsbOp();
    if (!op) { tt_object_release(pin); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    op->iface_id = iface_id;
    op->pipe_id = pipe_id;
    op->is_in = is_in;
    op->is_ctrl = is_ctrl;
    op->ov = ov;
    op->guest_buf = buf;
    op->guest_len = xfer_len;
    op->issuer = tt_issuer();
    if (timeout_ms > 0) op->deadline_ns = winusb_mono_ns() + (uint64_t)timeout_ms * 1000000ull;

    size_t alloc_len = is_ctrl ? (size_t)8 + xfer_len : (size_t)xfer_len;
    if (alloc_len > 0) {
        uint8_t *raw = (uint8_t *)malloc(alloc_len);
        if (!raw) { delete op; tt_object_release(pin); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        op->data.reset(raw);
        op->data_len = alloc_len;
    }
    if (is_ctrl) {
        uint8_t *d = op->data.get();
        d[0] = pkt->RequestType;
        d[1] = pkt->Request;
        uint16_t val = pkt->Value, idx = pkt->Index, len16 = (uint16_t)xfer_len;
        memcpy(d + 2, &val, 2);
        memcpy(d + 4, &idx, 2);
        memcpy(d + 6, &len16, 2);
        if (!is_in && xfer_len && !tt_peek_copy(d + 8, buf, xfer_len)) {
            delete op; tt_object_release(pin); tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE;
        }
    } else if (!is_in && xfer_len && !tt_peek_copy(op->data.get(), buf, xfer_len)) {
        delete op; tt_object_release(pin); tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE;
    }
    op->urb.type = urb_type;
    op->urb.endpoint = is_ctrl ? 0u : pipe_id;
    op->urb.buffer = op->data.get();
    op->urb.buffer_length = (int)op->data_len;
    op->urb.usercontext = op;

    tt_overlapped_start(ov);
    pthread_mutex_lock(&async->mu);
    if (tt_io_closed(pin) || async->stop || async->closed_ifaces.count(iface_id)) {
        pthread_mutex_unlock(&async->mu);
        delete op;
        tt_object_release(pin);
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    if (!start_reaper_locked(async.get()) || !tt::try_vec_grow(async->ops, async->ops.size() + 1u)) {
        pthread_mutex_unlock(&async->mu);
        delete op;
        tt_object_release(pin);
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    WINUSB_OVERLAPPED *ovp = (WINUSB_OVERLAPPED *)ov;
    if (!tt_poke(&ovp->InternalHigh, (ULONG_PTR)0) || !tt_poke<true>(&ovp->Internal, (ULONG_PTR)0x103u)) {
        pthread_mutex_unlock(&async->mu);
        delete op;
        tt_object_release(pin);
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    async->ops.push_back(op);
    int r = usbfs_ioctl(fd, USBDEVFS_SUBMITURB, &op->urb);
    int e = errno;
    if (r < 0) {
        for (size_t i = async->ops.size(); i-- > 0; ) {
            if (async->ops[i] == op) { async->ops[i] = async->ops.back(); async->ops.pop_back(); break; }
        }
        (void)tt_poke<true>(&ovp->Internal, (ULONG_PTR)0xC0000001u);
        pthread_mutex_unlock(&async->mu);
        tt_ov_wake_if_needed(ov);
        delete op;
        tt_object_release(pin);
        tt_set_last_error(tt_errno_to_win(e));
        return FALSE;
    }
    wake_reaper(async.get());
    pthread_mutex_unlock(&async->mu);
    tt_object_release(pin);
    tt_set_last_error(997 /* ERROR_IO_PENDING */);
    return FALSE;
}

bool parse_pipes_for_alt(const std::vector<uint8_t> &config_desc, UCHAR iface_number, UCHAR alt_setting,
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
            if (!tt::try_vec_grow(pipes_out, pipes_out.size() + 1u)) return false;
            pipes_out.push_back(pi);
        }
        p += p[0];
    }
    return true;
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
    int fd;
    do { fd = open((syspath + "/descriptors").c_str(), O_RDONLY | O_CLOEXEC); } while (fd < 0 && errno == EINTR);
    if (fd < 0) return;
    uint8_t buf[2048];
    for (;;) {
        ssize_t r;
        do { r = read(fd, buf, sizeof buf); } while (r < 0 && errno == EINTR);
        if (r <= 0) break;
        size_t need = 0;
        if (__builtin_add_overflow(out.size(), (size_t)r, &need) || !tt::try_vec_grow(out, need)) {
            out.clear();
            break;
        }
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
        do { fd = open(node, mode | O_CLOEXEC); } while (fd < 0 && errno == EINTR);
        if (fd < 0 && wr && !rd)
            do { fd = open(node, O_RDWR | O_CLOEXEC); } while (fd < 0 && errno == EINTR);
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
    if (!o->u.file.path) { tt_object_release(o); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return INVALID_HANDLE_VALUE; }
    o->u.file.overlapped = (flags & 0x40000000u /* FILE_FLAG_OVERLAPPED */) != 0;
    bool tracked = false;
    {
        tt::SysvScopedLock lk(g_winusb_lock);
        if (g_winusb_devs.find(o) != g_winusb_devs.end() || tt::try_hash_insert_probe(g_winusb_devs)) {
            g_winusb_devs[o] = WinUsbDev{ vid, pid, bus, devnum, std::move(syspath), std::move(product) };
            __atomic_add_fetch(&tt_winusb_dev_count, 1u, __ATOMIC_RELEASE);
            tracked = true;
        }
    }
    if (!tracked) { tt_object_release(o); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return INVALID_HANDLE_VALUE; }
    HANDLE h = tt_handle_alloc(o);
    if (!h) { tt_object_release(o); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return INVALID_HANDLE_VALUE; }
    tt_set_last_error(0);
    return h;
}

bool tt_winusb_cancel(tt_object *o, void *ov, tt_thread *only)
{
    std::shared_ptr<WinUsbAsync> async;
    {
        tt::SysvScopedLock lk(g_winusb_lock);
        auto it = g_winusb_devs.find(o);
        if (it != g_winusb_devs.end()) async = it->second.async;
    }
    if (!async) return false;
    return cancel_async_ops(async.get(), 0, -1, ov, only);
}

void tt_winusb_thread_gone(tt_thread *t)
{
    if (!t || !t->serial) return;
    uintptr_t after = 0;
    for (;;) {
        uintptr_t keys[16];
        std::shared_ptr<WinUsbAsync> batch[16];
        size_t n = 0;
        {
            tt::SysvScopedLock lk(g_winusb_lock);
            for (auto &kv : g_winusb_devs) {
                if (!kv.second.async) continue;
                uintptr_t k = (uintptr_t)kv.first;
                if (k <= after) continue;
                if (n == 16 && k >= keys[15]) continue;
                size_t pos = n < 16 ? n++ : 15;
                while (pos > 0 && keys[pos - 1] > k) {
                    keys[pos] = keys[pos - 1];
                    batch[pos] = std::move(batch[pos - 1]);
                    pos--;
                }
                keys[pos] = k;
                batch[pos] = kv.second.async;
            }
        }
        if (!n) break;
        after = keys[n - 1];
        for (size_t i = 0; i < n; i++) cancel_async_ops(batch[i].get(), 0, -1, nullptr, t);
    }
}

void tt_winusb_release(tt_object *o)
{
    std::shared_ptr<WinUsbAsync> async;
    {
        tt::SysvScopedLock lk(g_winusb_lock);
        auto it = g_winusb_devs.find(o);
        if (it != g_winusb_devs.end()) {
            async = std::move(it->second.async);
            g_winusb_devs.erase(it);
            __atomic_sub_fetch(&tt_winusb_dev_count, 1u, __ATOMIC_RELEASE);
        }
    }
    if (async) {
        cancel_async_ops(async.get(), 0, -1, nullptr, nullptr);
        bool join_reaper = false;
        pthread_t th{};
        pthread_mutex_lock(&async->mu);
        async->stop = true;
        wake_reaper(async.get());
        if (async->reaper_running) { join_reaper = true; th = async->reaper; async->reaper_running = false; }
        pthread_mutex_unlock(&async->mu);
        if (join_reaper) pthread_join(th, nullptr);
    }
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
    bool found = false, oom = false;
    {
        tt::SysvScopedLock lk(g_winusb_lock);
        auto it = g_winusb_devs.find(o.get());
        if (it != g_winusb_devs.end()) {
            if (!tt::try_str_reserve(wdev.syspath, it->second.syspath.size()) ||
                !tt::try_str_reserve(wdev.product, it->second.product.size())) {
                oom = true;
            } else {
                wdev.vid = it->second.vid;
                wdev.pid = it->second.pid;
                wdev.bus = it->second.bus;
                wdev.devnum = it->second.devnum;
                wdev.syspath = it->second.syspath;
                wdev.product = it->second.product;
                found = true;
            }
        }
    }
    if (oom) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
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
    std::unique_ptr<WinUsbInterface> ui(new (std::nothrow) WinUsbInterface());
    if (!ui) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    static uint64_t next_iface_id = 0;
    ui->id = __atomic_add_fetch(&next_iface_id, 1u, __ATOMIC_RELAXED);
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
    uint64_t my_id = ui->id;
    bool inserted = false;
    {
        tt::SysvScopedLock lk(g_winusb_lock);
        if (g_winusb_ifaces.find(key) != g_winusb_ifaces.end() || tt::try_hash_insert_probe(g_winusb_ifaces)) {
            g_winusb_ifaces[key] = std::move(ui);
            inserted = true;
        }
    }
    if (!inserted) {
        if (ui->claimed && ui->fd >= 0) {
            unsigned int ifnum = ui->iface_number;
            (void)usbfs_ioctl(ui->fd, USBDEVFS_RELEASEINTERFACE, &ifnum);
        }
        tt_object_release(ui->dev_obj);
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    if (!tt_probe_poke_copy(iface, &key, sizeof key)) {
        std::unique_ptr<WinUsbInterface> doomed;
        {
            tt::SysvScopedLock lk(g_winusb_lock);
            auto it = g_winusb_ifaces.find(key);
            if (it != g_winusb_ifaces.end() && it->second && it->second->id == my_id) {
                doomed = std::move(it->second);
                g_winusb_ifaces.erase(it);
            }
        }
        if (doomed) {
            if (doomed->claimed && doomed->fd >= 0) {
                unsigned int ifnum = doomed->iface_number;
                (void)usbfs_ioctl(doomed->fd, USBDEVFS_RELEASEINTERFACE, &ifnum);
            }
            if (doomed->dev_obj) tt_object_release(doomed->dev_obj);
        }
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_WinUsb_Free(void *iface)
{
    if (!iface) return TRUE; /* Win11 26100: WinUsb_Free(NULL) is a no-op returning TRUE */
    std::unique_ptr<WinUsbInterface> doomed;
    std::shared_ptr<WinUsbAsync> async;
    {
        tt::SysvScopedLock lk(g_winusb_lock);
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
        if (doomed && doomed->dev_obj) {
            auto dit = g_winusb_devs.find(doomed->dev_obj);
            if (dit != g_winusb_devs.end()) async = dit->second.async;
        }
    }
    if (async && doomed) cancel_async_ops(async.get(), doomed->id, -1, nullptr, nullptr, true);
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
    void *zero = nullptr;
    if (!tt_poke_copy(assoc_out, &zero, sizeof(zero))) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    void *res = nullptr;
    {
        tt::SysvScopedLock lk(g_winusb_lock);
        WinUsbInterface *obj = find_iface_locked(iface);
        if (!obj) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
        if (index >= obj->associated.size()) { tt_set_last_error(ERR_NO_MORE_ITEMS); return FALSE; }
        res = obj->associated[index];
    }
    if (!tt_poke_copy(assoc_out, &res, sizeof(res))) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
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
    ULONG zero = 0;
    if (!tt_poke_copy(len_out, &zero, sizeof(zero))) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    if (buf_len && (!buf || !tt_mem_writable(buf, buf_len))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    std::vector<uint8_t> staged;
    {
        tt::SysvScopedLock lk(g_winusb_lock);
        WinUsbInterface *obj = find_iface_locked(iface);
        if (!obj) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
        const std::vector<uint8_t> *src = nullptr;
        if (desc_type == 1 /* USB_DEVICE_DESCRIPTOR_TYPE */) src = &obj->device_desc;
        else if (desc_type == 2 /* USB_CONFIGURATION_DESCRIPTOR_TYPE */) src = &obj->config_desc;
        if (!src || src->empty()) { tt_set_last_error(ERR_GEN_FAILURE); return FALSE; }
        ULONG copy_len = (ULONG)std::min<size_t>(buf_len, src->size());
        if (copy_len) {
            if (!tt::try_vec_grow(staged, copy_len)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
            staged.assign(src->begin(), src->begin() + copy_len);
        }
    }
    ULONG copy_len = (ULONG)staged.size();
    if (copy_len && !tt_poke_copy(buf, staged.data(), copy_len)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    if (!tt_poke_copy(len_out, &copy_len, sizeof(copy_len))) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    return TRUE;
}

static WINAPI BOOL tt_WinUsb_QueryInterfaceSettings(void *iface, UCHAR alt_index, USB_INTERFACE_DESCRIPTOR *desc)
{
    if (!desc || !tt_mem_writable(desc, sizeof(*desc))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    USB_INTERFACE_DESCRIPTOR staged{};
    {
        tt::SysvScopedLock lk(g_winusb_lock);
        WinUsbInterface *obj = find_iface_locked(iface);
        if (!obj) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
        if (alt_index >= obj->alt_settings.size()) { tt_set_last_error(ERR_NO_MORE_ITEMS); return FALSE; }
        staged = obj->alt_settings[alt_index];
    }
    if (!tt_poke_copy(desc, &staged, sizeof(staged))) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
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
        tt::SysvScopedLock lk(g_winusb_lock);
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
        tt::SysvScopedLock lk(g_winusb_lock);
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
            std::vector<WINUSB_PIPE_INFORMATION> new_pipes;
            if (!parse_pipes_for_alt(obj->config_desc, obj->iface_number, setting, new_pipes)) {
                tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                return FALSE;
            }
            obj->alt_setting = setting;
            obj->pipes.swap(new_pipes);
            return TRUE;
        }
    }
    struct usbdevfs_setinterface si = { ifnum, setting };
    int r = usbfs_ioctl(fd, USBDEVFS_SETINTERFACE, &si);
    int e = errno;
    tt_object_release(pin);
    if (r < 0) { tt_set_last_error(tt_errno_to_win(e)); return FALSE; }
    {
        tt::SysvScopedLock lk(g_winusb_lock);
        WinUsbInterface *obj = find_iface_locked(iface);
        if (!obj) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
        std::vector<WINUSB_PIPE_INFORMATION> new_pipes;
        if (!parse_pipes_for_alt(obj->config_desc, obj->iface_number, setting, new_pipes)) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        obj->alt_setting = setting;
        obj->pipes.swap(new_pipes);
    }
    return TRUE;
}

static WINAPI BOOL tt_WinUsb_GetCurrentAlternateSetting(void *iface, UCHAR *setting)
{
    if (!setting || !tt_mem_writable(setting, sizeof(*setting))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    UCHAR cur = 0;
    {
        tt::SysvScopedLock lk(g_winusb_lock);
        WinUsbInterface *obj = find_iface_locked(iface);
        if (!obj) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
        cur = obj->alt_setting;
    }
    if (!tt_poke_copy(setting, &cur, sizeof(cur))) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    return TRUE;
}

static WINAPI BOOL tt_WinUsb_QueryPipe(void *iface, UCHAR alt_setting, UCHAR pipe_index, void *pipe_info_out)
{
    if (!pipe_info_out || !tt_mem_writable(pipe_info_out, sizeof(WINUSB_PIPE_INFORMATION))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    WINUSB_PIPE_INFORMATION staged{};
    {
        tt::SysvScopedLock lk(g_winusb_lock);
        WinUsbInterface *obj = find_iface_locked(iface);
        if (!obj) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
        if (alt_setting == obj->alt_setting) {
            if (pipe_index >= obj->pipes.size()) {
                tt_set_last_error(ERR_NO_MORE_ITEMS);
                return FALSE;
            }
            staged = obj->pipes[pipe_index];
        } else {
            std::vector<WINUSB_PIPE_INFORMATION> alt_pipes;
            if (!parse_pipes_for_alt(obj->config_desc, obj->iface_number, alt_setting, alt_pipes)) {
                tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                return FALSE;
            }
            if (pipe_index >= alt_pipes.size()) {
                tt_set_last_error(ERR_NO_MORE_ITEMS);
                return FALSE;
            }
            staged = alt_pipes[pipe_index];
        }
    }
    if (!tt_poke_copy(pipe_info_out, &staged, sizeof(staged))) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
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
    uint8_t staged[64];
    if (!tt_peek_copy(staged, val, val_len)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    std::vector<uint8_t> v;
    if (!tt::try_vec_grow(v, val_len)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    v.assign(staged, staged + val_len);
    tt::SysvScopedLock lk(g_winusb_lock);
    WinUsbInterface *obj = find_iface_locked(iface);
    if (!obj) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    uint64_t key = ((uint64_t)pipe_id << 32) | policy_type;
    auto it = obj->pipe_policies.find(key);
    if (it != obj->pipe_policies.end()) {
        it->second.swap(v);
    } else {
        if (!tt::try_hash_insert_probe(obj->pipe_policies)) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        obj->pipe_policies.emplace(key, std::move(v));
    }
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
        tt::SysvScopedLock lk(g_winusb_lock);
        WinUsbInterface *obj = find_iface_locked(iface);
        if (!obj) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
        uint64_t key = ((uint64_t)pipe_id << 32) | policy_type;
        auto it = obj->pipe_policies.find(key);
        if (it != obj->pipe_policies.end()) {
            if (!tt::try_vec_grow(data, it->second.size())) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
            data = it->second;
            has_data = true;
        }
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
    if (len_out && !tt_poke(len_out, (ULONG)0)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (buf_len && (!buf || !tt_mem_writable(buf, buf_len))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (ov && !tt_mem_writable(ov, sizeof(WINUSB_OVERLAPPED))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    UCHAR ep = (UCHAR)(pipe_id | 0x80u);
    if (ov) return submit_async(iface, ep, true, false, nullptr, buf, buf_len, ov);
    int fd = -1;
    tt_object *pin = nullptr;
    ULONG timeout_ms = 5000;
    bool is_intr = false;
    {
        tt::SysvScopedLock lk(g_winusb_lock);
        WinUsbInterface *obj = find_iface_locked(iface);
        if (!obj) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
        is_intr = pipe_is_interrupt_locked(obj, ep);
        if (!is_intr && obj->fd >= 0 && obj->claimed && obj->dev_obj && tt_object_try_ref(obj->dev_obj)) {
            fd = obj->fd;
            pin = obj->dev_obj;
            timeout_ms = lookup_pipe_timeout_locked(obj, ep, 5000);
        }
    }
    if (is_intr) return submit_sync_interrupt(iface, ep, true, buf, buf_len, len_out);
    if (fd < 0) { tt_set_last_error(ERR_GEN_FAILURE); return FALSE; }
    struct usbdevfs_bulktransfer bt{};
    bt.ep = ep;
    bt.len = buf_len;
    bt.timeout = timeout_ms;
    bt.data = buf;
    int r = usbfs_ioctl(fd, USBDEVFS_BULK, &bt);
    int e = errno;
    tt_object_release(pin);
    if (r < 0) { tt_set_last_error(tt_errno_to_win(e)); return FALSE; }
    if (len_out && !tt_poke(len_out, (ULONG)r)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    return TRUE;
}

static WINAPI BOOL tt_WinUsb_WritePipe(void *iface, UCHAR pipe_id, UCHAR *buf, ULONG buf_len, ULONG *len_out, void *ov)
{
    if (!ov && !len_out) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (len_out && !tt_poke(len_out, (ULONG)0)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (buf_len && (!buf || !tt_mem_readable(buf, buf_len))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (ov && !tt_mem_writable(ov, sizeof(WINUSB_OVERLAPPED))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    UCHAR ep = (UCHAR)(pipe_id & 0x7Fu);
    if (ov) return submit_async(iface, ep, false, false, nullptr, buf, buf_len, ov);
    int fd = -1;
    tt_object *pin = nullptr;
    ULONG timeout_ms = 5000;
    bool is_intr = false;
    {
        tt::SysvScopedLock lk(g_winusb_lock);
        WinUsbInterface *obj = find_iface_locked(iface);
        if (!obj) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
        is_intr = pipe_is_interrupt_locked(obj, ep);
        if (!is_intr && obj->fd >= 0 && obj->claimed && obj->dev_obj && tt_object_try_ref(obj->dev_obj)) {
            fd = obj->fd;
            pin = obj->dev_obj;
            timeout_ms = lookup_pipe_timeout_locked(obj, ep, 5000);
        }
    }
    if (is_intr) return submit_sync_interrupt(iface, ep, false, buf, buf_len, len_out);
    if (fd < 0) { tt_set_last_error(ERR_GEN_FAILURE); return FALSE; }
    struct usbdevfs_bulktransfer bt{};
    bt.ep = ep;
    bt.len = buf_len;
    bt.timeout = timeout_ms;
    bt.data = buf;
    int r = usbfs_ioctl(fd, USBDEVFS_BULK, &bt);
    int e = errno;
    tt_object_release(pin);
    if (r < 0) { tt_set_last_error(tt_errno_to_win(e)); return FALSE; }
    if (len_out && !tt_poke(len_out, (ULONG)r)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    return TRUE;
}

static WINAPI BOOL tt_WinUsb_ControlTransfer(void *iface, WINUSB_SETUP_PACKET pkt, UCHAR *buf, ULONG buf_len, ULONG *len_out, void *ov)
{
    if (!ov && !len_out) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (len_out && !tt_poke(len_out, (ULONG)0)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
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
    if (ov) return submit_async(iface, 0, dir_in, true, &pkt, buf, buf_len, ov);
    int fd = -1;
    tt_object *pin = nullptr;
    ULONG timeout_ms = 5000;
    {
        tt::SysvScopedLock lk(g_winusb_lock);
        WinUsbInterface *obj = find_iface_locked(iface);
        if (!obj) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
        if (obj->fd >= 0 && obj->dev_obj && tt_object_try_ref(obj->dev_obj)) {
            fd = obj->fd;
            pin = obj->dev_obj;
            timeout_ms = lookup_pipe_timeout_locked(obj, 0, 5000);
        }
    }
    if (fd < 0) { tt_set_last_error(ERR_GEN_FAILURE); return FALSE; }
    if (buf_len > 0xFFFFu) { tt_object_release(pin); tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    struct usbdevfs_ctrltransfer ct{};
    ct.bRequestType = pkt.RequestType;
    ct.bRequest = pkt.Request;
    ct.wValue = pkt.Value;
    ct.wIndex = pkt.Index;
    ct.wLength = (uint16_t)std::min<ULONG>(pkt.Length, buf_len);
    ct.timeout = timeout_ms;
    ct.data = buf;
    int r = usbfs_ioctl(fd, USBDEVFS_CONTROL, &ct);
    int e = errno;
    tt_object_release(pin);
    if (r < 0) { tt_set_last_error(tt_errno_to_win(e)); return FALSE; }
    if (len_out && !tt_poke(len_out, (ULONG)r)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    return TRUE;
}

static WINAPI BOOL tt_WinUsb_ResetPipe(void *iface, UCHAR pipe_id)
{
    int fd = -1;
    tt_object *pin = nullptr;
    bool found_pipe = false;
    {
        tt::SysvScopedLock lk(g_winusb_lock);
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
        int e = errno;
        tt_object_release(pin);
        if (r < 0) { tt_set_last_error(tt_errno_to_win(e)); return FALSE; }
    }
    return TRUE;
}

static WINAPI BOOL tt_WinUsb_AbortPipe(void *iface, UCHAR pipe_id)
{
    std::shared_ptr<WinUsbAsync> async;
    tt_object *pin = nullptr;
    uint64_t iface_id = 0;
    bool found_pipe = false;
    {
        tt::SysvScopedLock lk(g_winusb_lock);
        WinUsbInterface *obj = find_iface_locked(iface);
        if (!obj) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
        iface_id = obj->id;
        for (const auto &p : obj->pipes) if (p.PipeId == pipe_id) { found_pipe = true; break; }
        if (found_pipe && obj->dev_obj && tt_object_try_ref(obj->dev_obj)) {
            pin = obj->dev_obj;
            auto dit = g_winusb_devs.find(pin);
            if (dit != g_winusb_devs.end()) async = dit->second.async;
        }
    }
    if (!found_pipe) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (async) cancel_async_ops(async.get(), iface_id, (int)pipe_id, nullptr, nullptr);
    if (pin) tt_object_release(pin);
    return TRUE;
}

static WINAPI BOOL tt_WinUsb_FlushPipe(void *iface, UCHAR pipe_id)
{
    tt::SysvScopedLock lk(g_winusb_lock);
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
    uint8_t staged[64];
    if (!tt_peek_copy(staged, val, val_len)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    std::vector<uint8_t> v;
    if (!tt::try_vec_grow(v, val_len)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    v.assign(staged, staged + val_len);
    tt::SysvScopedLock lk(g_winusb_lock);
    WinUsbInterface *obj = find_iface_locked(iface);
    if (!obj) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    auto it = obj->power_policies.find(policy_type);
    if (it != obj->power_policies.end()) {
        it->second.swap(v);
    } else {
        if (!tt::try_hash_insert_probe(obj->power_policies)) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        obj->power_policies.emplace(policy_type, std::move(v));
    }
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
        tt::SysvScopedLock lk(g_winusb_lock);
        WinUsbInterface *obj = find_iface_locked(iface);
        if (!obj) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
        auto it = obj->power_policies.find(policy_type);
        if (it != obj->power_policies.end()) {
            if (!tt::try_vec_grow(data, it->second.size())) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
            data = it->second;
            has_data = true;
        }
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
        tt::SysvScopedLock lk(g_winusb_lock);
        WinUsbInterface *obj = find_iface_locked(iface);
        if (!obj) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
        dev = obj->dev_handle;
    }
    auto gor = (BOOL (WINAPI *)(HANDLE, void *, DWORD *, BOOL))TT_CACHED_FN("kernel32", "GetOverlappedResult");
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
