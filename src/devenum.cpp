/*
 * Device enumeration: setupapi (SetupDi*), cfgmgr32 (CM_*), device change notifications
 * (CM_Register_Notification, RegisterDeviceNotification + WM_DEVICECHANGE).
 *
 * The device tree holds what Titania can show truthfully: HID devices from hidraw (src/hid.cpp) and
 * the bus devices above them, shaped like Windows' tree so that hidapi (SDL) finds bus types,
 * interface numbers and serial numbers where it looks for them:
 *
 *   HTREE\ROOT\0
 *     USB\VID_v&PID_p\<serial>                 composite USB device (class USB)
 *       USB\VID_v&PID_p&MI_ii\7&..             its HID interface (class HIDClass)
 *         HID\VID_v&PID_p&MI_ii[&Col0n]\8&..   one per top-level collection, interface {4d1e55b2-...}
 *     BTHENUM\{00001124-...}_VID&0002v_PID&p\..  Bluetooth HID device
 *       HID\{00001124-...}_VID&0002v_PID&p\..
 *
 *   USB\VID_v&PID_p\6&..                    an XInput pad without a hidraw node (xpad, a virtual pad), class
 *                                              XnaComposite, interface {ec87f1e3-...} (XUSB, src/xusb.cpp)
 *     HID\VID_v&PID_p&IG_00\8&..               its HID device (tt_hid_pads), as raw input shows it (src/user32_rawpads.cpp);
 *                                              below ROOT\VID_v&PID_p\.. and without IG_00 for a stick or a wheel
 *   <bus node of a HID pad>\<its HID prefix>&IG_00\9&..  the XUSB side of an XInput pad that is a HID device too
 *                                              (HID\VID_v&PID_p[&MI_ii]&IG_00; Bluetooth: HID\{00001124-...}_VID&0002v_PID&p&IG_00)
 *                                              (as xinputhid makes it on Windows), in the HID device's container:
 *                                              GameInput then takes the pad through XUSB only (one Gamepad with
 *                                              XInput's mapping). Not for Sony and Nintendo pads (no XInput driver)
 *
 *   PCI\VEN_v&DEV_d&SUBSYS_..&REV_..\3&..    the display adapter (class Display, interface {5b45201d-...})
 *     DISPLAY\DEL40A3\5&..&0&UID..            each monitor (class Monitor, interface {e6f07b5f-...}, EDID in
 *                                              its hardware key); src/display.cpp says who they are
 *
 * A DEVINST is the node's index + 1. Nodes are never removed: a device that went away stays as a
 * non-present ("phantom") node with the same DEVINST, as on Windows.
 */
#include "hid.h"
#include "util/sysv_lock.h"
#include "fingerprint.h"
#include "display.h"
#include "util/readlink_str.h"
#include "util/retire_drain.h"
#include "util/gpu_name.h"
#include "iphlpapi_shared.h"
#include "joystick.h"
#include "util/fnv1a.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/str_conv.h"
#include "util/guid.h"
#include "util/code_ptr.h"
#include "util/unwind_lock.h"
#include "util/unwind_undo.h"
#include "util/io_threads.h"
#include "util/plain_lock.h"
#include <atomic>
#include "util/fd_io.h"
#include "util/poll_eintr.h"
#include "util/steam_input_filter.h"
#include "util/uevent.h"
#include "util/filetime.h"
#include "util/host_clock.h"
#include "com.h"
extern const char tt_amd_driver_version[];     /* src/amd_gpu.cpp */
extern const char tt_amd_software_version[];   /* src/amd_gpu.cpp */
extern bool tt_cfgmgr_get_custom_devnode_prop(const char *inst_id_utf8, const void *fmtid_16, DWORD pid,
                                              DWORD *out_type, std::vector<uint8_t> *out_data);
extern void tt_cfgmgr_collect_custom_devnode_prop_keys(const char *inst_id_utf8,
                                                       void (*cb)(void *ctx, const void *fmtid_16, DWORD pid),
                                                       void *ctx);
extern bool tt_cfgmgr_delete_custom_devnode_prop(const char *inst_id_utf8, const void *fmtid_16, DWORD pid);
#include "user.h"
#include "util/sized_read.h"
#include <sys/eventfd.h>
#include <pthread.h>
#include <dirent.h>
#include <fcntl.h>
#include <poll.h>
#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <stdarg.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/inotify.h>
#include <unistd.h>
#include <string>
#include <vector>
#include <map>
#include <unordered_set>
#include "util/try_alloc.h"
#include <memory>
#include <algorithm>
#include <limits>
#include <new>

typedef DWORD CONFIGRET;
typedef ULONG DEVPROPTYPE;
struct DEVPROPKEY { GUID fmtid; ULONG pid; };
static_assert(sizeof(DEVPROPKEY) == 20, "DEVPROPKEY size");

enum : CONFIGRET {
    CR_SUCCESS = 0, CR_OUT_OF_MEMORY = 2, CR_INVALID_POINTER = 3, CR_INVALID_FLAG = 4, CR_INVALID_DEVNODE = 5,
    CR_NO_SUCH_DEVNODE = 0xD, CR_ALREADY_SUCH_DEVNODE = 0x10, CR_FAILURE = 0x13, CR_BUFFER_SMALL = 0x1A,
    CR_NO_REGISTRY_HANDLE = 0x1C, CR_REGISTRY_ERROR = 0x1D, CR_INVALID_DEVICE_ID = 0x1E, CR_INVALID_DATA = 0x1F,
    CR_NO_SUCH_VALUE = 0x25, CR_NO_SUCH_REGISTRY_KEY = 0x2E, CR_INVALID_MACHINENAME = 0x2F, CR_REMOTE_COMM_FAILURE = 0x30,
    CR_MACHINE_UNAVAILABLE = 0x31, CR_NO_CM_SERVICES = 0x32, CR_ACCESS_DENIED = 0x33, CR_CALL_NOT_IMPLEMENTED = 0x34,
    CR_INVALID_PROPERTY = 0x35, CR_NO_SUCH_DEVICE_INTERFACE = 0x37, CR_INVALID_REFERENCE_STRING = 0x38,
};
enum : DWORD {
    ERROR_NOT_FOUND_ = 1168, ERROR_INVALID_USER_BUFFER = 1784,
    ERROR_NO_ASSOCIATED_CLASS = 0xE0000200, ERROR_CLASS_MISMATCH = 0xE0000201,
    ERROR_NO_DRIVER_SELECTED = 0xE0000203, ERROR_KEY_DOES_NOT_EXIST = 0xE0000204,
    ERROR_INVALID_DEVINST_NAME = 0xE0000205, ERROR_INVALID_CLASS = 0xE0000206,
    ERROR_DEVINST_ALREADY_EXISTS = 0xE0000207, ERROR_INVALID_REG_PROPERTY = 0xE0000209,
    ERROR_NO_SUCH_DEVINST = 0xE000020B, ERROR_CANT_LOAD_CLASS_ICON = 0xE000020C,
    ERROR_DI_DO_DEFAULT = 0xE000020E, ERROR_NO_DEVICE_SELECTED = 0xE0000211,
    ERROR_NO_CLASSINSTALL_PARAMS = 0xE0000215, ERROR_INVALID_MACHINENAME = 0xE0000220,
    ERROR_NO_SUCH_DEVICE_INTERFACE = 0xE0000225,
};
enum : DEVPROPTYPE {
    DEVPROP_TYPE_EMPTY = 0, DEVPROP_TYPE_SBYTE = 2, DEVPROP_TYPE_BYTE = 3,
    DEVPROP_TYPE_INT16 = 4, DEVPROP_TYPE_UINT16 = 5, DEVPROP_TYPE_INT32 = 6, DEVPROP_TYPE_UINT32 = 7,
    DEVPROP_TYPE_INT64 = 8, DEVPROP_TYPE_UINT64 = 9, DEVPROP_TYPE_FLOAT = 10, DEVPROP_TYPE_DOUBLE = 11,
    DEVPROP_TYPE_GUID = 0xD, DEVPROP_TYPE_FILETIME = 0x10, DEVPROP_TYPE_BOOLEAN = 0x11,
    DEVPROP_TYPE_STRING = 0x12, DEVPROP_TYPE_SECURITY_DESCRIPTOR = 0x13,
    DEVPROP_TYPE_SECURITY_DESCRIPTOR_STRING = 0x14, DEVPROP_TYPE_ERROR = 0x17, DEVPROP_TYPE_NTSTATUS = 0x18,
    DEVPROP_TYPE_BINARY = 0x1003, DEVPROP_TYPE_STRING_LIST = 0x2012,
};

static const GUID GUID_DEVINTERFACE_HID = { 0x4D1E55B2, 0xF16F, 0x11CF, { 0x88, 0xCB, 0x00, 0x11, 0x11, 0x00, 0x00, 0x30 } };
/* the XUSB driver's interface (xusb22.sys, xinputhid.sys) and setup class (XnaComposite), from the Windows SDK's
 * xinput.h users and the driver INFs (xusb22.inf) */
static const GUID GUID_DEVINTERFACE_XUSB = { 0xEC87F1E3, 0xC13B, 0x4100, { 0xB5, 0xF7, 0x8B, 0x84, 0xD5, 0x42, 0x60, 0xCB } };
static const GUID GUID_XNACOMPOSITE = { 0xd61ca365, 0x5af4, 0x4486, { 0x99, 0x8b, 0x9d, 0xb4, 0x73, 0x4c, 0x6c, 0xa3 } };
static const GUID GUID_HIDCLASS = { 0x745a17a0, 0x74d3, 0x11d0, { 0xb6, 0xfe, 0x00, 0xa0, 0xc9, 0x0f, 0x57, 0xda } };
static const GUID GUID_USBCLASS = { 0x36fc9e60, 0xc465, 0x11cf, { 0x80, 0x56, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00 } };
static const GUID GUID_KEYBOARD = { 0x4d36e96b, 0xe325, 0x11ce, { 0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18 } };
static const GUID GUID_MOUSE = { 0x4d36e96f, 0xe325, 0x11ce, { 0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18 } };
static const GUID GUID_SYSTEM = { 0x4d36e97d, 0xe325, 0x11ce, { 0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18 } };
static const GUID GUID_DEVINTERFACE_MONITOR = { 0xe6f07b5f, 0xee97, 0x4a90, { 0xb0, 0x76, 0x33, 0xf5, 0x7b, 0xf4, 0xea, 0xa7 } };
static const GUID GUID_DEVINTERFACE_DISPLAY_ADAPTER = { 0x5b45201d, 0xf2f2, 0x4f3b, { 0x85, 0xbb, 0x30, 0xff, 0x1f, 0x95, 0x35, 0x99 } };
static const GUID GUID_DISPLAY_DEVICE_ARRIVAL = { 0x1ca05180, 0xa699, 0x450a, { 0x9a, 0x0c, 0xde, 0x4f, 0xbe, 0x3d, 0xdd, 0x89 } };
static const GUID GUID_MONITORCLASS = { 0x4d36e96e, 0xe325, 0x11ce, { 0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18 } };
static const GUID GUID_DISPLAYCLASS = { 0x4d36e968, 0xe325, 0x11ce, { 0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18 } };
static const GUID GUID_DISKDRIVE = { 0x4d36e967, 0xe325, 0x11ce, { 0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18 } };
static const GUID GUID_NETCLASS = { 0x4d36e972, 0xe325, 0x11ce, { 0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18 } };
static const GUID GUID_DEVINTERFACE_DISK = { 0x53f56307, 0xb6bf, 0x11d0, { 0x94, 0xf2, 0x00, 0xa0, 0xc9, 0x1e, 0xfb, 0x8b } };
static const GUID GUID_DEVINTERFACE_NET = { 0xcac88484, 0x7515, 0x4c03, { 0x82, 0xe6, 0x71, 0xa8, 0x7a, 0xba, 0xc3, 0x61 } };
static const GUID GUID_DEVINTERFACE_USB_DEVICE = { 0xA5DCBF10, 0x6530, 0x11D2, { 0x90, 0x1F, 0x00, 0xC0, 0x4F, 0xB9, 0x51, 0xED } };
static const GUID GUID_DEVINTERFACE_COMPORT = { 0x86E0D1E0, 0x8089, 0x11D0, { 0x9C, 0xE4, 0x08, 0x00, 0x3E, 0x30, 0x1F, 0x73 } };
static const GUID GUID_PORTS = { 0x4D36E978, 0xE325, 0x11CE, { 0xBF, 0xC1, 0x08, 0x00, 0x2B, 0xE1, 0x03, 0x18 } };
static const GUID GUID_BUS_PCI = { 0xc8ebdfb0, 0xb510, 0x11d0, { 0x80, 0xe5, 0x00, 0xa0, 0xc9, 0x25, 0x42, 0xe3 } };
static const GUID DEVPKEY_MONITOR = { 0xca085853, 0x16ce, 0x48aa, { 0xb1, 0x14, 0xde, 0x9c, 0x72, 0x33, 0x42, 0x23 } };     /* 1 GPU LUID, 2 output ID */
static const GUID GUID_BUS_USB = { 0x9d7debbc, 0xc85d, 0x11d1, { 0x9e, 0xb4, 0x00, 0x60, 0x08, 0xc3, 0xa1, 0x9a } };
static const GUID GUID_BUS_HID = { 0xeeaf37d0, 0x1963, 0x47c4, { 0xaa, 0x48, 0x72, 0x47, 0x6d, 0xb7, 0xcf, 0x49 } };
static const GUID GUID_BUS_BT = { 0x2bd67d8b, 0x8beb, 0x48d5, { 0x87, 0xe0, 0x6c, 0xda, 0x34, 0x28, 0x04, 0x0a } };

static const GUID DEVPKEY_DEVICE = { 0xa45c254e, 0xdf1c, 0x4efd, { 0x80, 0x20, 0x67, 0xd1, 0x46, 0xa8, 0x50, 0xe0 } };   /* pids below */
static const GUID DEVPKEY_INSTANCEID = { 0x78c34fc8, 0x104a, 0x4aca, { 0x9e, 0xa4, 0x52, 0x4d, 0x52, 0x99, 0x6e, 0x57 } };   /* 256 */
static const GUID DEVPKEY_RELATIONS = { 0x4340a6c5, 0x93fa, 0x4706, { 0x97, 0x2c, 0x7b, 0x64, 0x80, 0x08, 0xa5, 0xa7 } };    /* 2 status, 3 problem, 8 parent, 9 children */
static const GUID DEVPKEY_CONTAINER = { 0x8c7ed206, 0x3f8a, 0x4827, { 0xb3, 0xab, 0xae, 0x9e, 0x1f, 0xae, 0xfc, 0x6c } };   /* 2 */
static const GUID DEVPKEY_BUSDESC = { 0x540b947e, 0x8b40, 0x45bc, { 0xa8, 0xa2, 0x6a, 0x0b, 0x89, 0x4c, 0xbd, 0xa2 } };     /* 4 */
static const GUID DEVPKEY_NAME_ = { 0xb725f130, 0x47ef, 0x101a, { 0xa5, 0xf1, 0x02, 0x60, 0x8c, 0x9e, 0xeb, 0xac } };       /* 10 */
static const GUID DEVPKEY_IFACE = { 0x026e516e, 0xb814, 0x414b, { 0x83, 0xcd, 0x85, 0x6d, 0x6f, 0xef, 0x48, 0x22 } };       /* 3 enabled, 4 class guid */
static const GUID DEVPKEY_IFACE_HID = { 0xcbf38310, 0x4a17, 0x4310, { 0xa1, 0xeb, 0x24, 0x7f, 0x0b, 0x67, 0x59, 0x3b } };   /* 2 page, 3 usage, 4 ro, 5 vid, 6 pid, 7 ver */
static const GUID DEVPKEY_CLASS_NAME = { 0x259abffc, 0x50a7, 0x47ce, { 0xaf, 0x08, 0x68, 0xc9, 0xa7, 0xd7, 0x33, 0x66 } };  /* 2 desc, 3 class name */
static const GUID DEVPKEY_CLASS_REG  = { 0x4321918b, 0xf69e, 0x470d, { 0xa5, 0xde, 0x4d, 0x88, 0xc7, 0x5a, 0xd2, 0x4b } };  /* 19..29 class reg props */
static const GUID DEVPKEY_DRIVER     = { 0xa8b865dd, 0x2e3d, 0x4094, { 0xad, 0x97, 0xe5, 0x93, 0xa7, 0x0c, 0x75, 0xd6 } };  /* 2 date, 3 ver, 4 desc, 5 inf, 9 provider */

static const GUID *const builtin_iface_classes[] = {
    &GUID_DEVINTERFACE_HID, &GUID_DEVINTERFACE_XUSB, &GUID_DEVINTERFACE_MONITOR, &GUID_DEVINTERFACE_DISPLAY_ADAPTER,
    &GUID_DISPLAY_DEVICE_ARRIVAL, &GUID_DEVINTERFACE_DISK, &GUID_DEVINTERFACE_NET,
    &GUID_DEVINTERFACE_USB_DEVICE, &GUID_DEVINTERFACE_COMPORT,
};

static GUID load_guid(const GUID *p) { GUID g; memcpy(&g, p, sizeof g); return g; }
static void store_guid(GUID *p, const GUID &g) { memcpy(p, &g, sizeof g); }
static DEVPROPKEY load_propkey(const DEVPROPKEY *p) { DEVPROPKEY k; memcpy(&k, p, sizeof k); return k; }
static std::string guid_str(const GUID &g, bool upper = false) { return tt_guid_format_a(g, upper, true); }
static bool parse_guid(const std::string &in, GUID &out)
{
    size_t b = 0, e = in.size();
    while (b < e && isspace((unsigned char)in[b])) b++;
    while (e > b && isspace((unsigned char)in[e - 1])) e--;
    return tt_guid_parse_a(in.data() + b, e - b, &out, TT_GUID_BRACES_OPT);
}

/* setup classes Titania knows by name */
static const struct { const char *name; GUID guid; const char *desc; } classes[] = {
    { "HIDClass", GUID_HIDCLASS, "Human Interface Devices" },
    { "USB", GUID_USBCLASS, "Universal Serial Bus controllers" },
    { "Keyboard", GUID_KEYBOARD, "Keyboards" },
    { "Mouse", GUID_MOUSE, "Mice and other pointing devices" },
    { "System", GUID_SYSTEM, "System devices" },
    { "Monitor", GUID_MONITORCLASS, "Monitors" },
    { "Display", GUID_DISPLAYCLASS, "Display adapters" },
    { "XnaComposite", GUID_XNACOMPOSITE, "Xbox 360 Peripherals" },
    { "Net", GUID_NETCLASS, "Network adapters" },
    { "DiskDrive", GUID_DISKDRIVE, "Disk drives" },
    { "Ports", GUID_PORTS, "Ports (COM & LPT)" },
};

/* ================================================================== device nodes */

extern void tt_comm_enumerate_ports(std::vector<std::pair<int, std::string>> &out);

namespace {
enum Kind { K_ROOT, K_USBDEV, K_USBIF, K_BT, K_BUS, K_HID, K_ADAPTER, K_MONITOR, K_XUSB, K_DISK, K_NET, K_PORT, K_CUSTOM };
struct UsbDevInfo {
    uint16_t vid = 0, pid = 0, ver = 0;
    int bus = 0, devnum = 0;
    std::string syspath, product, mfg, serial;
};
/* K_DISK, K_NET: what the device is, as of the last scan */
struct HwInfo { std::string desc, mfg, service, friendly; GUID cls{}, bus{}; std::vector<std::string> hwids, compat; bool has_pci = false; ULONG pci_bus = 0, pci_addr = 0; };
static const char *adapter_service(uint16_t ven)
{
    return ven == 0x1002 ? "amdkmdag" : ven == 0x10DE ? "nvlddmkm" : ven == 0x8086 ? "igdkmd64" : "BasicDisplay";
}
/* Non-throwing intrusive refcounted handle for immutable Node snapshots (avoids throwing std::make_shared under -fno-exceptions). */
template <class T> struct ImmRef {
    struct Box { std::atomic<uint32_t> refs; T val; };
    Box *b = nullptr;
    ImmRef() = default;
    ImmRef(std::nullptr_t) noexcept {}
    explicit ImmRef(Box *p) noexcept : b(p) {}
    ImmRef(const ImmRef &o) noexcept : b(o.b) { if (b) b->refs.fetch_add(1, std::memory_order_relaxed); }
    ImmRef(ImmRef &&o) noexcept : b(o.b) { o.b = nullptr; }
    ~ImmRef() { reset(); }
    ImmRef &operator=(const ImmRef &o) noexcept {
        if (this != &o) {
            Box *nb = o.b;
            if (nb) nb->refs.fetch_add(1, std::memory_order_relaxed);
            reset();
            b = nb;
        }
        return *this;
    }
    ImmRef &operator=(ImmRef &&o) noexcept {
        if (this != &o) {
            Box *nb = o.b;
            o.b = nullptr;
            reset();
            b = nb;
        }
        return *this;
    }
    ImmRef &operator=(std::nullptr_t) noexcept { reset(); return *this; }
    void reset() noexcept {
        Box *old = b;
        b = nullptr;
        if (old && old->refs.fetch_sub(1, std::memory_order_acq_rel) == 1) delete old;
    }
    const T *operator->() const noexcept { return &b->val; }
    const T &operator*() const noexcept { return b->val; }
    const T *get() const noexcept { return b ? &b->val : nullptr; }
    explicit operator bool() const noexcept { return b != nullptr; }
    template <class... A> static ImmRef make(A &&...a) {
        return ImmRef(new (std::nothrow) Box{ 1u, T(std::forward<A>(a)...) });
    }
};
struct Node {
    std::string id; int parent; Kind kind; int dev, coll; bool present; bool notified;   /* notified: what the watcher last reported */
    ImmRef<tt_display_mon> mon;          /* K_MONITOR: immutable snapshot as of the last scan (kept for phantoms) */
    ImmRef<tt_display_adapter> adapter;  /* K_ADAPTER */
    ImmRef<tt_joy_info> joy;             /* K_XUSB: the pad as of the last scan (dev: its joystick id, coll: its HID device or -1) */
    GUID custom_cls{};            /* K_CUSTOM: setup class GUID */
    std::string custom_desc;      /* K_CUSTOM: device description */
    bool registered = true;       /* false for SetupDiCreateDeviceInfo before SetupDiRegisterDeviceInfo */
    bool removed = false;         /* true after SetupDiRemoveDevice on K_CUSTOM: ID may be recreated */
    bool disabled = false;        /* true after SetupDiChangeState(DICS_DISABLE) */
    bool seeded_reg = false;      /* true once built-in Enum/Class registry keys are seeded */
    int live_set_refs = 0;        /* number of live HDEVINFO sets currently referencing this node */
    ImmRef<HwInfo> hw;            /* K_DISK, K_NET */
    ImmRef<UsbDevInfo> usb;       /* K_USBDEV discovered via sysfs USB enumeration */
    DWORD devinst = 0;            /* lazy monotonic DEVINST handle (root = 1, located/created >= 2) */
    int ordinal = 0;              /* class_ordinal's answer, right while ordinal_gen == classes_gen */
    uint32_t ordinal_gen = 0;
    /* K_HID, K_XUSB: which connection of the device this is, 0 unknown (a device that goes and comes back has the same node); what the
     * watcher last reported of it */
    uint64_t conn = 0, noted_conn = 0;
    int noted_dev = -1;
};
void note(Node &n) { n.notified = n.present; n.noted_conn = n.conn; n.noted_dev = n.dev; }   /* nodes_lock held */
struct CustomIface {
    int ni;
    GUID cls;
    std::string ref;
    bool active;
    bool removed = false;
};
constexpr ULONG_PTR CUSTOM_IFACE_TAG = 0x40000000u;
bool usbdev_on, comport_on;
/* the device interface class a node exposes, or NULL */
const GUID *iface_class(const Node &n)
{
    Kind k = n.kind;
    return k == K_HID ? &GUID_DEVINTERFACE_HID : k == K_MONITOR ? &GUID_DEVINTERFACE_MONITOR : k == K_ADAPTER ? &GUID_DEVINTERFACE_DISPLAY_ADAPTER :
           k == K_XUSB ? &GUID_DEVINTERFACE_XUSB : k == K_DISK ? &GUID_DEVINTERFACE_DISK : k == K_NET ? &GUID_DEVINTERFACE_NET :
           k == K_PORT ? &GUID_DEVINTERFACE_COMPORT :
           (k == K_USBDEV && n.usb && __atomic_load_n(&usbdev_on, __ATOMIC_ACQUIRE)) ? &GUID_DEVINTERFACE_USB_DEVICE : nullptr;
}
/* Controllers are listed as what the joystick layer knows of them (K_XUSB, and K_HID for one without a hidraw node) once a program
 * asked for the XUSB or the HID interface class: listing them starts XInput's input thread, which others do not need */
bool xusb_on;
uint32_t sync_dirty_gen = 1, sync_clean_gen = 0;   /* atomic: bumped on inotify / kick / xusb_on */
uint64_t sync_last_ms = 0;                         /* atomic: monotonic ms of last completed sync */
int watcher_active = 0;                            /* atomic: 1 once inotify watch on dev dir is armed */
pthread_mutex_t sync_lock = PTHREAD_MUTEX_INITIALIZER;
pthread_cond_t sync_cv = PTHREAD_COND_INITIALIZER;
bool sync_in_progress = false;
uint64_t sync_now_ms()
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000 + (uint64_t)(ts.tv_nsec / 1000000);
}
bool pads_kick;                                    /* atomic: with the kick: a controller came or went */
void xusb_listener(void *, uint32_t, int type, int, int)
{
    if (type != TT_JOY_ADDED && type != -1) return;
    __atomic_store_n(&pads_kick, true, __ATOMIC_RELEASE);
    tt_devenum_kick();
}
void sync_nodes(bool force = false);
void want_xusb(const GUID *g)
{
    if (!g || __atomic_load_n(&xusb_on, __ATOMIC_ACQUIRE) || (!tt_guid_eq(*g, GUID_DEVINTERFACE_XUSB) && !tt_guid_eq(*g, GUID_DEVINTERFACE_HID))) return;
    static pthread_once_t once = PTHREAD_ONCE_INIT;
    pthread_once(&once, [] {
        tt_joy_listen(xusb_listener, nullptr);
        __atomic_store_n(&xusb_on, true, __ATOMIC_RELEASE);
        __atomic_add_fetch(&sync_dirty_gen, 1, __ATOMIC_RELEASE);
        sync_nodes();   /* those that are there now have not arrived */
    });
}
void want_usbdev(const GUID *g)
{
    if (!g || (memcmp(g, &GUID_DEVINTERFACE_USB_DEVICE, sizeof *g) && memcmp(g, &GUID_USBCLASS, sizeof *g)) ||
        __atomic_load_n(&usbdev_on, __ATOMIC_ACQUIRE)) return;
    __atomic_store_n(&usbdev_on, true, __ATOMIC_RELEASE);
    __atomic_add_fetch(&sync_dirty_gen, 1, __ATOMIC_RELEASE);
}
void want_comport(const GUID *g)
{
    if (!g || (memcmp(g, &GUID_DEVINTERFACE_COMPORT, sizeof *g) && memcmp(g, &GUID_PORTS, sizeof *g)) ||
        __atomic_load_n(&comport_on, __ATOMIC_ACQUIRE)) return;
    __atomic_store_n(&comport_on, true, __ATOMIC_RELEASE);
    __atomic_add_fetch(&sync_dirty_gen, 1, __ATOMIC_RELEASE);
}
void want_iface_class(const GUID *g, bool all = false)
{
    want_xusb(all ? &GUID_DEVINTERFACE_HID : g);
    want_usbdev(all ? &GUID_DEVINTERFACE_USB_DEVICE : g);
    want_comport(all ? &GUID_DEVINTERFACE_COMPORT : g);
}
uint32_t si_filter_hash()
{
    static const char *const keys[] = {
        "SDL_GAMECONTROLLER_IGNORE_DEVICES", "SDL_GAMECONTROLLER_IGNORE_DEVICES_EXCEPT",
        "SteamVirtualGamepadInfo", "TITANIA_HIDRAW_ALLOW", "TITANIA_HIDRAW_BLOCK",
        "PROTON_ENABLE_HIDRAW", "PROTON_DISABLE_HIDRAW", "TITANIA_USB_ROOT",
    };
    uint32_t h = TT_FNV1A_32_OFFSET;
    std::string v;
    for (const char *k : keys) {
        h = (h ^ 0xFFu) * TT_FNV1A_32_PRIME;
        if (tt_si_getenv(k, v))
            h = tt_fnv1a_32_update(h, v.data(), v.size());
    }
    return h ? h : 1u;
}
uint32_t sync_filter_hash = 0;

bool usb_read_text(const std::string &path, std::string &out)
{
    out.clear();
    int fd = tt_open_regular_ro(path.c_str());
    if (fd < 0) return false;
    char buf[256];
    ssize_t r;
    do { r = read(fd, buf, sizeof buf - 1); } while (r < 0 && errno == EINTR);
    close(fd);
    if (r <= 0) return false;
    buf[r] = 0;
    while (r > 0 && (buf[r - 1] == '\n' || buf[r - 1] == '\r' || buf[r - 1] == ' ')) buf[--r] = 0;
    out.assign(buf, (size_t)r);
    return true;
}
void scan_usb_devices(std::vector<UsbDevInfo> &out)
{
    out.clear();
    std::string root;
    tt_si_getenv("TITANIA_USB_ROOT", root);
    std::string base = root + "/sys/bus/usb/devices";
    DIR *dir = opendir(base.c_str());
    if (!dir) return;
    tt_si_policy pol;
    tt_si_load_policy(pol);
    struct dirent *e;
    while ((e = readdir(dir))) {
        if (e->d_name[0] == '.' || strchr(e->d_name, ':')) continue;
        std::string dpath = base + "/" + e->d_name;
        std::string s_vid, s_pid, s_bus, s_dev, s_ver, s_cls;
        if (!usb_read_text(dpath + "/idVendor", s_vid) || !usb_read_text(dpath + "/idProduct", s_pid)) continue;
        if (!usb_read_text(dpath + "/busnum", s_bus) || !usb_read_text(dpath + "/devnum", s_dev)) continue;
        unsigned vid = (unsigned)strtoul(s_vid.c_str(), nullptr, 16);
        unsigned pid = (unsigned)strtoul(s_pid.c_str(), nullptr, 16);
        int bus = atoi(s_bus.c_str()), devnum = atoi(s_dev.c_str());
        if (!vid || vid > 0xFFFF || pid > 0xFFFF || bus <= 0 || devnum <= 0) continue;
        if (usb_read_text(dpath + "/bDeviceClass", s_cls) && strtoul(s_cls.c_str(), nullptr, 16) == 9 && vid == 0x1d6b)
            continue; /* skip Linux virtual root hubs */
        UsbDevInfo u;
        u.vid = (uint16_t)vid; u.pid = (uint16_t)pid; u.bus = bus; u.devnum = devnum;
        if (usb_read_text(dpath + "/bcdDevice", s_ver)) u.ver = (uint16_t)strtoul(s_ver.c_str(), nullptr, 16);
        usb_read_text(dpath + "/product", u.product);
        usb_read_text(dpath + "/manufacturer", u.mfg);
        usb_read_text(dpath + "/serial", u.serial);
        char *real = realpath(dpath.c_str(), nullptr);
        u.syspath = real ? real : dpath;
        free(real);
        if (tt_si_device_hidden(pol, TT_SI_WINUSB, u.vid, u.pid, u.product.c_str(), false)) continue;
        out.push_back(std::move(u));
    }
    closedir(dir);
    std::sort(out.begin(), out.end(), [](const UsbDevInfo &a, const UsbDevInfo &b) {
        return a.bus != b.bus ? a.bus < b.bus : a.devnum < b.devnum;
    });
}

pthread_mutex_t nodes_lock = PTHREAD_MUTEX_INITIALIZER;
std::vector<Node> nodes;
uint32_t classes_gen = 1;   /* nodes_lock: raised where a node there is may get another class (class_ordinal) */
std::vector<CustomIface> custom_ifaces;

const char BT_HID_UUID[] = "{00001124-0000-1000-8000-00805f9b34fb}";

bool serial_ok(const char *s)
{
    if (!*s || strlen(s) > 64) return false;
    for (; *s; s++) if (!isalnum((unsigned char)*s) && *s != '_' && *s != '-') return false;
    return true;
}
std::string fmt(const char *f, ...) __attribute__((format(printf, 1, 2)));
std::string fmt(const char *f, ...)
{
    char b[512]; va_list a; va_start(a, f); vsnprintf(b, sizeof b, f, a); va_end(a);
    return b;
}
bool composite(const tt_hid_dev *d) { return d->bus == 3 && d->num_ifaces > 1 && d->iface >= 0; }
std::string mi(const tt_hid_dev *d) { return composite(d) ? fmt("&MI_%02X", d->iface) : ""; }

int add_node_locked(const std::string &id, int parent, Kind k, int dev, int coll)
{
    for (size_t i = 0; i < nodes.size(); i++)
        if (!strcasecmp(nodes[i].id.c_str(), id.c_str())) { nodes[i].present = true; nodes[i].parent = parent; nodes[i].dev = dev; nodes[i].coll = coll; return (int)i; }
    if (!tt::try_vec_grow(nodes, nodes.size() + 1u) || !tt::try_alloc_probe(id.size() + 1u)) return -1;
    nodes.push_back({ id, parent, k, dev, coll, true, false, nullptr, nullptr, nullptr });
    return (int)nodes.size() - 1;
}
uint32_t fnv(const char *s) { return tt_fnv1a_32(s, strlen(s)); }
/* Windows' inbox driver of a class (input.inf, monitor.inf, disk.inf, display.inf): 6-21-2006, the build's version */
tt_display_driver inbox_driver(const char *inf)
{
    return { "Microsoft", "", inf, "10.0." TT_WIN_BUILD_STR ".1", "6-21-2006", "20060621000000.000000-000", 127953216000000000ULL,
             ((uint64_t)TT_WIN_MAJOR << 48) | ((uint64_t)TT_WIN_MINOR << 32) | ((uint64_t)TT_WIN_BUILD << 16) | 1 };
}
/* the published name of a third-party driver package ("oem<n>.inf", the number its install order gave it): stable per driver */
std::string oem_inf(const std::string &driver) { return fmt("oem%u.inf", 2 + fnv(driver.c_str()) % 40u); }
/* the hidraw device an input device belongs to (its sysfs directory is below the HID device's), or -1 */
int hid_of_input(const char *syspath, int n)
{
    if (!*syspath) return -1;
    for (int di = 0; di < n; di++) {
        tt_hid_dev *d = tt_hid_get(di);
        size_t l = d ? strlen(d->syspath) : 0;
        if (tt_hid_present(d) && l && !strncmp(syspath, d->syspath, l) && syspath[l] == '/') return di;
    }
    return -1;
}

/* a pad XInput serves: its HID game collection carries "&IG_00" (SDL and others skip the HID/DirectInput view of
 * such a device); 00 is the XInput interface of the device, not the user index, so the name does not depend on
 * discovery order */
bool xinput_served(const tt_joy_info &j) { return j.xinput_slot >= 0; }
/* Sony and Nintendo pads are HID devices only on Windows (no XInput driver), and HID users (GameInput's own
 * mappings, SDL, Steam) know them with touchpad, motion and lights: no XUSB side */
bool sony_or_nintendo(uint16_t vid) { return vid == 0x054C || vid == 0x057E; }
/* the HID device's game collection (Generic Desktop joystick, gamepad, multi-axis controller), or -1 */
int game_coll(const tt_hid_dev *d)
{
    for (int c = 0; c < d->ncoll; c++)
        if (d->coll[c].usage_page == 1 && (d->coll[c].usage == 4 || d->coll[c].usage == 5 || d->coll[c].usage == 8)) return c;
    return -1;
}
/* the HID\... hardware ID part of a HID device: a Bluetooth device's is HID\{00001124-...}_VID&0002vvvv_PID&pppp */
std::string hid_prefix(const tt_hid_dev *d)
{
    if (d->bus == 3) return fmt("HID\\VID_%04X&PID_%04X%s", d->vid, d->pid, mi(d).c_str());
    if (d->bus == 5 && !d->evdev) return fmt("HID\\%s_VID&0002%04X_PID&%04X", BT_HID_UUID, d->vid, d->pid);
    return fmt("HID\\VID_%04X&PID_%04X", d->vid, d->pid);
}
/* the instance ID of a HID collection (ig: an XInput pad's game collection) */
std::string hid_id(const tt_hid_dev *d, int c, bool ig)
{
    std::string col = d->ncoll > 1 ? fmt("&Col%02d", c + 1) : "";
    return fmt("%s%s%s\\8&%08x&0&%04x", hid_prefix(d).c_str(), ig ? "&IG_00" : "", col.c_str(), d->hash, c);
}
/* the physical position of a pad: the USB device above its input device, else the input device itself (virtual
 * pads), else its node; never the connection counter, so a pad that comes back keeps its names */
std::string pad_position(const tt_joy_info &j)
{
    std::string pos = j.syspath;
    for (std::string up = pos; up.size() > 1; up = up.substr(0, up.rfind('/')))
        if (!access((up + "/idVendor").c_str(), F_OK)) { pos = up; break; }
    return pos.empty() ? std::string(j.path) : pos;
}
/* immediate readability check for hidraw (devenum's IN_ATTRIB watcher re-syncs if udev grants R_OK later) */
bool hid_node_readable_now(int di)
{
    char node[512];
    return tt_hid_copy_node(di, node, sizeof node) && *node && !access(node, R_OK);
}
/* a pad without a usable hidraw game collection: its XUSB device, its HID device's hash */
std::string pad_xusb_id(const tt_joy_info &j, uint16_t vid, uint16_t pid)
{
    return fmt("USB\\VID_%04X&PID_%04X\\6&%08X&0&1", vid, pid, fnv((pad_position(j) + "/xusb").c_str()));
}
uint32_t pad_hid_hash(const tt_joy_info &j) { return fnv((pad_position(j) + "/hid").c_str()); }

void seed_builtin_nodes();
pthread_mutex_t seed_lock = PTHREAD_MUTEX_INITIALIZER;
/* a disk as Windows' disk.inf node names it; the hardware IDs from the SCSI inquiry data (vendor 8, product 16, revision 4
 * characters, blanks as '_'). shortcut: Linux has an NVMe disk's whole model, not stornvme's translated product field */
HwInfo disk_hw(const tt_fp::disk &d)
{
    auto field = [](const std::string &v, size_t n) {
        std::string r = v.substr(0, n);
        r.resize(n, ' ');
        for (char &c : r) if ((unsigned char)c <= ' ' || (unsigned char)c > '~' || c == ',' || c == '\\') c = '_';
        return r;
    };
    std::string v = field(d.vendor, 8), p = field(d.model, 16), r = field(d.firmware, 4);
    HwInfo h;
    h.desc = "Disk drive"; h.mfg = "(Standard disk drives)"; h.service = "disk"; h.friendly = d.model;
    h.cls = GUID_DISKDRIVE;
    h.hwids = { "SCSI\\Disk" + v + p + r, "SCSI\\Disk" + v + p, "SCSI\\Disk" + v, "SCSI\\" + v + p + r[0], v + p + r[0], "GenDisk" };
    h.compat = { "SCSI\\Disk", "SCSI\\RAW" };
    return h;
}
/* a physical network adapter (tt_devenum_nic): its bus IDs without the instance part, without and with the revision */
HwInfo nic_hw(const tt_devenum_nic_info &n, const char *ifname = nullptr)
{
    HwInfo h;
    h.desc = n.desc; h.mfg = n.mfg; h.service = n.service; h.cls = GUID_NETCLASS;
    h.bus = n.instance_id.compare(0, 4, "USB\\") ? GUID_BUS_PCI : GUID_BUS_USB;
    if (ifname && tt_guid_eq(h.bus, GUID_BUS_PCI)) {
        std::string dp = tt_fp::host_path(("/sys/class/net/" + std::string(ifname) + "/device").c_str());
        if (char *rp = realpath(dp.c_str(), nullptr)) {
            const char *bn = strrchr(rp, '/');
            bn = bn ? bn + 1 : rp;
            unsigned dom = 0, bus = 0, dev = 0, fn = 0;
            if (sscanf(bn, "%x:%x:%x.%x", &dom, &bus, &dev, &fn) == 4) {
                h.has_pci = true;
                h.pci_bus = (ULONG)bus;
                h.pci_addr = (ULONG)((dev << 16) | (fn & 0xFFFFu));
            }
            free(rp);
        }
    }
    std::string hw = n.instance_id.substr(0, n.instance_id.rfind('\\'));
    size_t rev = hw.find("&REV_");
    h.hwids = { hw };
    if (rev != std::string::npos) h.hwids.push_back(hw.substr(0, rev));
    return h;
}
static void sync_in_progress_unwind(void *p)
{
    if (!p) return;
    tt::PlainLock sl(sync_lock);
    sync_in_progress = false;
    pthread_cond_broadcast(&sync_cv);
}
/* rescan and bring the tree up to date (cached via watcher inotify dirty gen, or 50 ms TTL when watcher isn't running) */
void sync_nodes(bool force)
{
    constexpr uint64_t SYNC_TTL_MS = 50;
    uint32_t fhash = si_filter_hash();
    if (__atomic_load_n(&sync_filter_hash, __ATOMIC_ACQUIRE) != fhash) force = true;
    if (!force) {
        uint32_t d = __atomic_load_n(&sync_dirty_gen, __ATOMIC_ACQUIRE);
        if (__atomic_load_n(&sync_clean_gen, __ATOMIC_ACQUIRE) == d) {
            if (__atomic_load_n(&watcher_active, __ATOMIC_ACQUIRE)) return;
            uint64_t last = __atomic_load_n(&sync_last_ms, __ATOMIC_ACQUIRE);
            if (last && sync_now_ms() - last < SYNC_TTL_MS) return;
        }
    }
    tt::UnwindUndo sync_undo(nullptr, sync_in_progress_unwind, /*at_end=*/true);
    uint32_t target = 0;
    {
        tt::SysvScopedLock sl(sync_lock);
        while (sync_in_progress) {
            if (tt_process_only_exiter()) return;
            tt_cond_wait_look(&sync_cv, &sync_lock);
        }
        target = __atomic_load_n(&sync_dirty_gen, __ATOMIC_ACQUIRE);
        if (!force && __atomic_load_n(&sync_clean_gen, __ATOMIC_RELAXED) == target) {
            if (__atomic_load_n(&watcher_active, __ATOMIC_ACQUIRE)) return;
            uint64_t last = __atomic_load_n(&sync_last_ms, __ATOMIC_RELAXED);
            if (last && sync_now_ms() - last < SYNC_TTL_MS) return;
        }
        sync_in_progress = true;
        sync_undo.held((void *)1);
        tt_nosuspend_enter();   /* prevent SuspendThread from parking the gate owner before release */
    }
    /* Collect hardware/sysfs/HID/display snapshots off sync_lock so I/O never blocks lock waiters. */
    int n = tt_hid_refresh();
    /* the pads: for XUSB nodes, and to name the game collection of an XInput pad's HID device */
    const bool pads_on = __atomic_load_n(&xusb_on, __ATOMIC_ACQUIRE);   /* read once: a list without pads is not their first listing */
    bool want_pads = pads_on;
    for (int di = 0; di < n && !want_pads; di++) {
        tt_hid_dev *d = tt_hid_get(di);
        want_pads = tt_hid_present(d) && game_coll(d) >= 0;
    }
    std::unique_ptr<tt_joy_info[]> pads;
    size_t npads = 0;
    if (want_pads) {
        int np = tt_joy_list(nullptr, 0);
        for (int tries = 0; np > 0 && tries < 4; tries++) {
            std::unique_ptr<tt_joy_info[]> tmp(new (std::nothrow) tt_joy_info[(size_t)np]);
            if (!tmp) break;
            int got = tt_joy_list(tmp.get(), np);
            if (got <= 0) break;
            if (got <= np) { pads = std::move(tmp); npads = (size_t)got; break; }
            if (tries == 3) { pads = std::move(tmp); npads = (size_t)np; break; }
            np = got;
        }
    }
    /* the disks (as Win32_DiskDrive numbers them) and physical network adapters (as Win32_NetworkAdapter names them) */
    std::vector<std::pair<std::string, HwInfo>> hw_nodes[2];
    for (const tt_fp::disk &dk : tt_fp::physical_disks())
        hw_nodes[0].push_back({ tt_devenum_disk_id(dk.vendor, dk.model, dk.name), disk_hw(dk) });
    if (DIR *nd = opendir(tt_fp::host_path("/sys/class/net").c_str())) {
        tt_devenum_nic_info ni;
        while (dirent *e = readdir(nd))
            if (e->d_name[0] != '.' && tt_devenum_nic(e->d_name, ni)) hw_nodes[1].push_back({ ni.instance_id, nic_hw(ni, e->d_name) });
        closedir(nd);
        /* driver key ordinals (0000, 0001) by instance ID, not readdir order */
        std::sort(hw_nodes[1].begin(), hw_nodes[1].end(), [](const auto &x, const auto &y) { return x.first < y.first; });
    }
    std::vector<tt_display_adapter> ads;
    tt_display_adapters(ads);
    std::vector<UsbDevInfo> usb_devs;
    if (__atomic_load_n(&usbdev_on, __ATOMIC_ACQUIRE)) scan_usb_devices(usb_devs);
    std::vector<std::pair<int, std::string>> com_ports;
    if (__atomic_load_n(&comport_on, __ATOMIC_ACQUIRE)) tt_comm_enumerate_ports(com_ports);
    std::vector<char> ig((size_t)(n > 0 ? n : 0));   /* the HID device is an XInput pad's (usable hidraw) */
    std::vector<tt_hid_pad> evpads;                  /* pads without a usable hidraw game collection */
    struct PadScan { int di = -1; bool usable = false; int ev_idx = -1; uint16_t vid = 0, pid = 0, ver = 0; };
    std::vector<PadScan> pad_scans(npads);
    for (size_t pi = 0; pi < npads; pi++) {
        const auto &j = pads[pi];
        int di = hid_of_input(j.syspath, n);
        tt_hid_dev *hd = di >= 0 ? tt_hid_get(di) : nullptr;
        bool usable = hd && hid_node_readable_now(di) && game_coll(hd) >= 0;
        uint16_t vid, pid, ver;
        tt_hid_pad_ids(hd, j.vendor, j.product, j.version, &vid, &pid, &ver);
        pad_scans[pi] = { di, usable, -1, vid, pid, ver };
        if (usable) {
            if (xinput_served(j)) ig[(size_t)di] = 1;
        } else {
            pad_scans[pi].ev_idx = (int)evpads.size();
            evpads.push_back({ &j, pad_hid_hash(j), fnv(pad_xusb_id(j, vid, pid).c_str()), di });
        }
    }
    std::vector<int> evdevs(evpads.size());
    tt_hid_pads(evpads.data(), (int)evpads.size(), evdevs.data());
    std::vector<char> suppress_game((size_t)(n > 0 ? n : 0));
    if (pads_on) {
        for (size_t i = 0; i < evpads.size(); i++)
            if (evpads[i].raw_hid >= 0 && evdevs[i] >= 0) suppress_game[(size_t)evpads[i].raw_hid] = 1;
    }
    std::vector<uint64_t> conn((size_t)(n > 0 ? n : 0));   /* a hidraw node by its inode (its change time: udev's chmod changes it too) */
    for (int di = 0; di < n; di++) {
        char node[512];
        struct stat st;
        if (tt_hid_copy_node(di, node, sizeof node) && *node && !stat(node, &st)) conn[(size_t)di] = (uint64_t)st.st_ino ^ (uint64_t)st.st_rdev << 40;
    }
    bool need_seed = false;
    {
    tt::SysvScopedLock l(nodes_lock);
    classes_gen++;
    if (nodes.empty() && tt::try_vec_grow(nodes, 1u))
        nodes.push_back({ "HTREE\\ROOT\\0", -1, K_ROOT, -1, -1, true, true, nullptr, nullptr, nullptr });
    if (!nodes.empty()) {
    for (size_t i = 1; i < nodes.size(); i++) if (nodes[i].kind != K_CUSTOM) { nodes[i].present = false; if (nodes[i].kind == K_USBDEV) nodes[i].usb.reset(); }
    for (int di = 0; di < n; di++) {
        tt_hid_dev *d = tt_hid_get(di);
        if (!tt_hid_present(d) || d->evdev) continue;
        int parent;
        if (d->bus == 3) {
            std::string inst = serial_ok(d->serial) ? d->serial : fmt("6&%08X&0&1", d->usb_hash);
            int usb = add_node_locked(fmt("USB\\VID_%04X&PID_%04X\\%s", d->vid, d->pid, inst.c_str()), 0, K_USBDEV, di, -1);
            if (usb < 0) continue;
            parent = composite(d) ? add_node_locked(fmt("USB\\VID_%04X&PID_%04X&MI_%02X\\7&%08X&0&%04X", d->vid, d->pid, d->iface, d->usb_hash, d->iface), usb, K_USBIF, di, -1) : usb;
        } else if (d->bus == 5) {
            parent = add_node_locked(fmt("BTHENUM\\%s_VID&0002%04X_PID&%04X\\7&%08X&0&%s_C00000000", BT_HID_UUID, d->vid, d->pid, d->usb_hash,
                                         serial_ok(d->serial) ? d->serial : "000000000000"), 0, K_BT, di, -1);
        } else {
            /* I2C HID devices are ACPI ones; virtual (uhid) and other buses are root-enumerated, as software HID devices are on Windows */
            const char *bus = d->bus == 0x18 ? "ACPI\\PNP0C50" : "ROOT";
            parent = add_node_locked(fmt("%s\\VID_%04X&PID_%04X\\%08X", bus, d->vid, d->pid, d->usb_hash), 0, K_BUS, di, -1);
        }
        if (parent < 0) continue;
        int gc_raw = game_coll(d);
        int gc = ig[(size_t)di] ? gc_raw : -1;
        for (int c = 0; c < d->ncoll; c++) {
            if (suppress_game[(size_t)di] && c == gc_raw) continue;
            int hn = add_node_locked(hid_id(d, c, c == gc), parent, K_HID, di, c);
            if (hn >= 0 && conn[(size_t)di]) nodes[hn].conn = conn[(size_t)di];
        }
    }
    /* Ensure virtual HID, mouse, and keyboard nodes exist when headless/sandboxed or when hidraw
     * nodes for mouse/keyboard are root-only (unless TITANIA_HID_ROOT explicitly supplies a synthetic
     * HID tree); drop each fallback's registered flag if real devices arrive. */
    std::string hid_root_s;
    bool synthetic_hid_root = tt_si_getenv("TITANIA_HID_ROOT", hid_root_s);
    bool has_hid = false, has_mouse = false, has_kbd = false;
    for (size_t i = 1; i < nodes.size(); i++) {
        if (nodes[i].kind != K_HID || !nodes[i].present || nodes[i].dev < 0) continue;
        has_hid = true;
        if (tt_hid_dev *d = tt_hid_get(nodes[i].dev)) {
            if (nodes[i].coll >= 0 && nodes[i].coll < d->ncoll) {
                const tt_hid_coll &c = d->coll[nodes[i].coll];
                if (c.usage_page == 1 && (c.usage == 1 || c.usage == 2)) has_mouse = true;
                else if (c.usage_page == 1 && (c.usage == 6 || c.usage == 7)) has_kbd = true;
            }
        }
    }
    if (!synthetic_hid_root && (!has_hid || !has_mouse || !has_kbd)) {
        int bus = add_node_locked("ROOT\\VID_0000&PID_0000\\00000000", 0, K_BUS, -1, -1);
        if (bus >= 0) {
            nodes[bus].registered = true;
            if (!has_hid) {
                int vhid = add_node_locked("HID\\VID_0000&PID_0000\\8&0000000a&0&0000", bus, K_HID, -1, 0);
                if (vhid >= 0) nodes[vhid].registered = true;
            }
            if (!has_mouse) {
                int vm = add_node_locked("HID\\VID_045E&PID_00CB\\6&1a2b3c4d&0&0000", bus, K_HID, -1, 1);
                if (vm >= 0) nodes[vm].registered = true;
            }
            if (!has_kbd) {
                int vk = add_node_locked("HID\\VID_045E&PID_0750\\6&1a2b3c4d&0&0000", bus, K_HID, -1, 2);
                if (vk >= 0) nodes[vk].registered = true;
            }
        }
    }
    for (size_t i = 1; i < nodes.size(); i++) {
        if (nodes[i].dev != -1) continue;
        if (nodes[i].kind == K_HID) {
            if (synthetic_hid_root || (nodes[i].coll == 0 && has_hid) || (nodes[i].coll == 1 && has_mouse) || (nodes[i].coll == 2 && has_kbd))
                nodes[i].registered = false;
        } else if (nodes[i].kind == K_BUS && (synthetic_hid_root || (has_hid && has_mouse && has_kbd))) {
            nodes[i].registered = false;
        }
    }
    /* XInput pads (gamepads XInput serves) and their XUSB interface: on the HID device's bus node when the pad
     * is a hidraw device too, else a USB device of their own (named after the physical device, so a pad that
     * comes back is the same node); one without hidraw node has its HID device here too */
    static bool pads_listed;   /* nodes_lock */
    if (pads_on) {
    for (size_t pi = 0; pi < npads; pi++) {
        auto &j = pads[pi];
        const PadScan &ps = pad_scans[pi];
        int ni, pd = ps.ev_idx >= 0 ? evdevs[(size_t)ps.ev_idx] : -1;
        bool xusb = xinput_served(j) && tt_joy_is_gamepad(&j) && !sony_or_nintendo(ps.vid);
        if (!xusb && pd < 0) continue;
        if (!xusb)
            ni = add_node_locked(fmt("ROOT\\VID_%04X&PID_%04X\\%08X", ps.vid, ps.pid, tt_hid_get(pd)->hash), 0, K_BUS, pd, -1);
        else if (ps.usable) {
            tt_hid_dev *d = tt_hid_get(ps.di);
            int parent = 0;
            for (size_t i = 1; i < nodes.size(); i++)
                if (nodes[i].present && nodes[i].dev == ps.di && (nodes[i].kind == K_USBDEV || nodes[i].kind == K_USBIF || nodes[i].kind == K_BT || nodes[i].kind == K_BUS)) parent = (int)i;
            ni = add_node_locked(fmt("%s&IG_00\\9&%08X&0&0000", hid_prefix(d).c_str(), d->hash), parent, K_XUSB, (int)j.id, ps.di);
        } else
            ni = add_node_locked(pad_xusb_id(j, ps.vid, ps.pid), 0, K_XUSB, (int)j.id, -1);
        if (ni < 0) continue;
        if (xusb) {
            tt_joy_info jc = j;
            jc.vendor = ps.vid; jc.product = ps.pid; jc.version = ps.ver;
            nodes[ni].joy = ImmRef<tt_joy_info>::make(jc);
            nodes[ni].conn = j.id;
        }
        if (!pads_listed) note(nodes[ni]);
        if (pd < 0) continue;
        int hn = add_node_locked(hid_id(tt_hid_get(pd), 0, xinput_served(j)), ni, K_HID, pd, 0);
        if (hn >= 0) {
            nodes[hn].conn = j.id;
            if (!pads_listed) note(nodes[hn]);
        }
    }
    pads_listed = true;
    }
    /* every display adapter Win32_VideoController and DXGI list (bug: the first only), the monitors on the first */
    int first_an = -1;
    for (const tt_display_adapter &ad : ads) {
        int an = add_node_locked(tt_display_adapter_id(ad), 0, K_ADAPTER, -1, -1);
        if (an < 0) continue;
        nodes[an].adapter = ImmRef<tt_display_adapter>::make(ad);
        if (first_an < 0) first_an = an;
        bool has_arrival = false;
        for (const auto &ci : custom_ifaces)
            if (ci.ni == an && tt_guid_eq(ci.cls, GUID_DISPLAY_DEVICE_ARRIVAL) && ci.ref.empty()) { has_arrival = true; break; }
        if (!has_arrival && tt::try_vec_grow(custom_ifaces, custom_ifaces.size() + 1u))
            custom_ifaces.push_back({ an, GUID_DISPLAY_DEVICE_ARRIVAL, "", true });
    }
    for (int i = 0; i < tt_wl_monitor_count() && first_an >= 0; i++) {
        tt_display_mon m;
        tt_display_monitor(i, &m);
        int mn = add_node_locked(tt_display_monitor_id(m), first_an, K_MONITOR, i, -1);
        if (mn >= 0) nodes[mn].mon = ImmRef<tt_display_mon>::make(m);
    }
    for (int k = 0; k < 2; k++)
        for (auto &h : hw_nodes[k]) {
            int hn = add_node_locked(h.first, 0, k ? K_NET : K_DISK, -1, -1);
            if (hn >= 0) nodes[hn].hw = ImmRef<HwInfo>::make(std::move(h.second));
        }
    for (const UsbDevInfo &u : usb_devs) {
        int existing = -1;
        size_t ulen = u.syspath.size();
        for (size_t i = 1; i < nodes.size(); i++) {
            if (!nodes[i].present || nodes[i].kind != K_USBDEV || nodes[i].dev < 0) continue;
            if (tt_hid_dev *hd = tt_hid_get(nodes[i].dev)) {
                if (ulen && !strncmp(hd->syspath, u.syspath.c_str(), ulen) && (hd->syspath[ulen] == '/' || hd->syspath[ulen] == 0)) {
                    existing = (int)i;
                    break;
                }
            }
        }
        int un = existing;
        if (un < 0) {
            std::string inst = serial_ok(u.serial.c_str()) ? u.serial : fmt("6&%08X&0&1", fnv(u.syspath.c_str()));
            un = add_node_locked(fmt("USB\\VID_%04X&PID_%04X\\%s", u.vid, u.pid, inst.c_str()), 0, K_USBDEV, -1, -1);
        }
        if (un >= 0) nodes[un].usb = ImmRef<UsbDevInfo>::make(u);
    }
    for (const auto &cp : com_ports) {
        add_node_locked(fmt("ACPI\\PNP0501\\COM%d", cp.first), 0, K_PORT, cp.first, -1);
    }
    for (size_t i = 1; i < nodes.size(); i++) {
        if (nodes[i].kind != K_CUSTOM && nodes[i].registered && !nodes[i].seeded_reg) {
            need_seed = true;
            break;
        }
    }
    }
    }
    if (need_seed) seed_builtin_nodes();
    uint64_t now = sync_now_ms();
    {
        tt::SysvScopedLock sl(sync_lock);
        __atomic_store_n(&sync_filter_hash, fhash, __ATOMIC_RELEASE);
        __atomic_store_n(&sync_last_ms, now ? now : 1, __ATOMIC_RELEASE);
        __atomic_store_n(&sync_clean_gen, target, __ATOMIC_RELEASE);
        sync_in_progress = false;
        sync_undo.end();
        pthread_cond_broadcast(&sync_cv);
        tt_nosuspend_leave();
    }
}
static DWORD next_devinst_handle = 2;
static DWORD devinst_of_locked(int ni)
{
    if (ni < 0 || (size_t)ni >= nodes.size()) return 0;
    if (ni == 0) { nodes[0].devinst = 1; return 1; }
    if (!nodes[ni].devinst) nodes[ni].devinst = next_devinst_handle++;
    return nodes[ni].devinst;
}
static DWORD devinst_of(int ni)
{
    tt::SysvScopedLock l(nodes_lock);
    return devinst_of_locked(ni);
}
static int node_of_locked(DWORD devinst)
{
    if (devinst == 0) return -1;
    if (devinst == 1) return nodes.empty() ? -1 : 0;
    for (size_t i = 1; i < nodes.size(); i++)
        if (nodes[i].devinst == devinst) return (int)i;
    return -1;
}
/* the node of a DEVINST, or -1 */
int node_of(DWORD devinst)
{
    tt::SysvScopedLock l(nodes_lock);
    return node_of_locked(devinst);
}
Node node_copy(int i) { tt::SysvScopedLock l(nodes_lock); return nodes[i]; }
int node_count() { tt::SysvScopedLock l(nodes_lock); return (int)nodes.size(); }

/* "\\?\<instance ID, # for \>#{interface class}[\<ref>]"; on Windows HID/XUSB paths keep the
 * bus+hardware prefix ("\\?\HID#VID_...#") uppercase and lowercase the instance ID and GUID suffix. */
std::string iface_path_for(const Node &n, const GUID &cls, const std::string &ref = "")
{
    std::string p = "\\\\?\\" + n.id;
    int hashes = 0;
    for (size_t i = 4; i < p.size(); i++) {
        if (p[i] == '\\') { p[i] = '#'; hashes++; }
        else if (n.kind == K_HID || n.kind == K_XUSB)
            p[i] = (hashes < 2) ? (char)toupper((unsigned char)p[i]) : (char)tolower((unsigned char)p[i]);
    }
    p += "#" + guid_str(cls);
    if (!ref.empty()) p += "\\" + ref;
    return p;
}
std::string iface_path(const Node &n)
{
    const GUID *g = iface_class(n);
    return iface_path_for(n, g ? *g : GUID_DEVINTERFACE_HID);
}
struct IfaceRef {
    int ni = -1;
    GUID cls{};
    std::string ref;
    bool active = false;
    ULONG_PTR token = 0;   /* builtin: ni + 1; custom: CUSTOM_IFACE_TAG | (ci + 1) */
    bool removed = false;
};
bool resolve_iface_token(ULONG_PTR token, IfaceRef &out)
{
    tt::SysvScopedLock l(nodes_lock);
    if (!token) return false;
    if (token & CUSTOM_IFACE_TAG) {
        size_t ci = (size_t)(token & ~CUSTOM_IFACE_TAG) - 1;
        if (ci >= custom_ifaces.size()) return false;
        const CustomIface &c = custom_ifaces[ci];
        if (c.ni < 0 || (size_t)c.ni >= nodes.size()) return false;
        out = { c.ni, c.cls, c.ref, c.active && nodes[c.ni].present, token, c.removed };
        return true;
    }
    size_t ni = (size_t)token - 1;
    if (ni >= nodes.size()) return false;
    const GUID *ic = iface_class(nodes[ni]);
    if (!ic) return false;
    out = { (int)ni, *ic, "", nodes[ni].present, token, false };
    return true;
}
bool find_iface_ex(const char *path, bool sync, IfaceRef &out)
{
    if (!path) return false;
    if (sync) sync_nodes();
    if (!strncmp(path, "\\\\.\\", 4)) path += 4; else if (!strncmp(path, "\\\\?\\", 4)) path += 4;
    tt::SysvScopedLock l(nodes_lock);
    for (size_t i = 0; i < nodes.size(); i++) {
        if (!nodes[i].registered) continue;
        const GUID *ic = iface_class(nodes[i]);
        if (ic && !strcasecmp(iface_path_for(nodes[i], *ic).c_str() + 4, path)) {
            out = { (int)i, *ic, "", nodes[i].present, (ULONG_PTR)i + 1 };
            return true;
        }
    }
    for (size_t ci = 0; ci < custom_ifaces.size(); ci++) {
        const CustomIface &c = custom_ifaces[ci];
        if (c.ni < 0 || (size_t)c.ni >= nodes.size() || !nodes[c.ni].registered) continue;
        if (!strcasecmp(iface_path_for(nodes[c.ni], c.cls, c.ref).c_str() + 4, path)) {
            out = { c.ni, c.cls, c.ref, c.active && nodes[c.ni].present, CUSTOM_IFACE_TAG | ((ULONG_PTR)ci + 1) };
            return true;
        }
    }
    return false;
}
int find_iface(const char *path, bool sync)
{
    IfaceRef r;
    return find_iface_ex(path, sync, r) ? r.ni : -1;
}
bool find_iface_alias(const IfaceRef &src, const GUID &alias_cls, IfaceRef &out)
{
    tt::SysvScopedLock l(nodes_lock);
    if (src.ni < 0 || (size_t)src.ni >= nodes.size()) return false;
    const GUID *ic = iface_class(nodes[src.ni]);
    if (ic && tt_guid_eq(*ic, alias_cls) && src.ref.empty()) {
        out = { src.ni, *ic, "", nodes[src.ni].present, (ULONG_PTR)src.ni + 1 };
        return true;
    }
    for (size_t ci = 0; ci < custom_ifaces.size(); ci++) {
        const CustomIface &c = custom_ifaces[ci];
        if (c.ni == src.ni && tt_guid_eq(c.cls, alias_cls) && !strcasecmp(c.ref.c_str(), src.ref.c_str())) {
            out = { c.ni, c.cls, c.ref, c.active && nodes[c.ni].present, CUSTOM_IFACE_TAG | ((ULONG_PTR)ci + 1) };
            return true;
        }
    }
    return false;
}
int find_id_locked(const char *id)
{
    for (size_t i = 0; i < nodes.size(); i++) if (!nodes[i].removed && !strcasecmp(nodes[i].id.c_str(), id)) return (int)i;
    return -1;
}
int find_id(const char *id)
{
    tt::SysvScopedLock l(nodes_lock);
    return find_id_locked(id);
}
/* Strict device instance ID / reference string / class name validators: prevent HKLM path injection */
bool valid_id_segment(const std::string &seg)
{
    if (seg.empty() || seg.find("..") != std::string::npos) return false;
    for (unsigned char c : seg)
        if (c < 0x21 || c > 0x7E || c == '\\' || c == '/' || c == ',') return false;
    return true;
}
bool valid_devinst_id(const std::string &id)
{
    if (id.empty() || id.size() >= 200 /* MAX_DEVICE_ID_LEN */) return false;
    size_t s1 = id.find('\\');
    if (s1 == std::string::npos) return false;
    size_t s2 = id.find('\\', s1 + 1);
    if (s2 == std::string::npos || id.find('\\', s2 + 1) != std::string::npos) return false;
    return valid_id_segment(id.substr(0, s1)) && valid_id_segment(id.substr(s1 + 1, s2 - s1 - 1)) && valid_id_segment(id.substr(s2 + 1));
}
bool valid_gen_id_name(const std::string &name)
{
    return name.size() <= 185 && valid_id_segment(name);
}
bool valid_ref_string(const std::string &ref)
{
    if (ref.empty()) return true;
    if (ref.size() > 128 || ref.find("..") != std::string::npos) return false;
    for (unsigned char c : ref)
        if (c < 0x20 || c > 0x7E || c == '\\' || c == '/') return false;
    return true;
}
bool valid_class_name(const std::string &name)
{
    if (name.empty() || name.size() > 32 || name.find("..") != std::string::npos) return false;
    for (unsigned char c : name)
        if (c < 0x20 || c > 0x7E || c == '\\' || c == '/') return false;
    return true;
}

/* ---- string conversion & registry helpers ---- */
std::string w2s(const WCHAR *w) { if (!w) return ""; char *s = tt_w2u(w, -1); std::string r = s ? s : ""; free(s); return r; }
std::string a2s(const char *s)
{
    if (!s || !*s) return "";
    char *u = tt_a2u(s, -1, tt_acp);
    std::string r = u ? u : "";
    free(u);
    return r;
}
/* UTF-16 copy of UTF-8 s into out (cap chars, with NUL); returns chars needed (with NUL) */
DWORD put_w(const std::string &s, WCHAR *out, DWORD cap)
{
    int n = tt_utf8_to_utf16(s.c_str(), (int)s.size(), NULL, 0);
    if (out && cap > (DWORD)n) { tt_utf8_to_utf16(s.c_str(), (int)s.size(), out, n); out[n] = 0; }
    return (DWORD)n + 1;
}
DWORD put_a(const std::string &s, char *out, DWORD cap)
{
    char *a = tt_u2a(s.c_str(), (int)s.size(), tt_acp);
    if (!a) { if (out && cap) out[0] = 0; return 1; }
    size_t n = strlen(a);
    if (out && cap > n) memcpy(out, a, n + 1);
    free(a);
    return (DWORD)n + 1;
}
void copy_trunc_w(const std::string &s, WCHAR *out, size_t cap)
{
    if (!cap) return;
    out[0] = 0;
    if (s.empty()) return;
    DWORD need = put_w(s, NULL, 0);
    std::vector<WCHAR> tmp(need);
    put_w(s, tmp.data(), need);
    size_t n = std::min<size_t>(need - 1, cap - 1);
    if (n) memcpy(out, tmp.data(), n * sizeof(WCHAR));
    out[n] = 0;
}
void copy_trunc_a(const std::string &s, char *out, size_t cap)
{
    if (!cap) return;
    out[0] = 0;
    if (s.empty()) return;
    DWORD need = put_a(s, NULL, 0);
    std::vector<char> tmp(need);
    put_a(s, tmp.data(), need);
    size_t n = std::min<size_t>(need - 1, cap - 1);
    if (n) memcpy(out, tmp.data(), n);
    out[n] = 0;
}
std::vector<uint8_t> u16_to_acp_bytes(const std::vector<uint8_t> &w, bool *oom = nullptr)
{
    if (oom) *oom = false;
    size_t wl = w.size() / 2u;
    if (wl == 0) return {};
    size_t wbytes = 0;
    if (wl > (size_t)INT_MAX || !tt::checked_mul(wl, sizeof(WCHAR), &wbytes)) {
        if (oom) *oom = true;
        return {};
    }
    std::unique_ptr<WCHAR, decltype(&free)> tmp((WCHAR *)malloc(wbytes), free);
    if (!tmp) {
        if (oom) *oom = true;
        return {};
    }
    memcpy(tmp.get(), w.data(), wbytes);
    int n = tt_utf16_to_mb(tt_acp, tmp.get(), (int)wl, nullptr, 0);
    if (n <= 0) return {};
    std::vector<uint8_t> out;
    if ((size_t)n > out.max_size() || !tt::try_alloc_probe((size_t)n)) {
        if (oom) *oom = true;
        return {};
    }
    out.resize((size_t)n);
    tt_utf16_to_mb(tt_acp, tmp.get(), (int)wl, (char *)out.data(), n);
    return out;
}
std::vector<uint8_t> acp_to_u16_bytes(const BYTE *buf, DWORD size, bool *oom = nullptr)
{
    if (oom) *oom = false;
    if (!buf || !size || size > (DWORD)INT_MAX) return {};
    int n = tt_mb_to_utf16(tt_acp, (const char *)buf, (int)size, nullptr, 0);
    if (n <= 0) return {};
    size_t bytes = 0;
    std::vector<uint8_t> out;
    if (!tt::checked_mul((size_t)n, (size_t)2u, &bytes) ||
        bytes > out.max_size() || !tt::try_alloc_probe(bytes)) {
        if (oom) *oom = true;
        return {};
    }
    out.resize(bytes);
    tt_mb_to_utf16(tt_acp, (const char *)buf, (int)size, (WCHAR *)out.data(), n);
    return out;
}
#define DEVENUM_CACHED_BUILTIN(dll, name) ({ static void *tt_cached_slot_ = nullptr; tt_cached_builtin(&tt_cached_slot_, "" dll, "" name); })
bool is_local_machine(const std::string &name)
{
    if (name.empty()) return true;
    const char *n = name.c_str();
    if (!strncmp(n, "\\\\", 2)) n += 2;
    if (!*n) return false;
    WCHAR cw[64]; DWORD cl = 64;
    typedef BOOL (WINAPI *gcn_t)(WCHAR *, DWORD *);
    return ((gcn_t)DEVENUM_CACHED_BUILTIN("kernel32", "GetComputerNameW"))(cw, &cl) && !strcasecmp(n, w2s(cw).c_str());
}

const HANDLE HKEY_CURRENT_USER_   = (HANDLE)(ULONG_PTR)0x80000001u;
const HANDLE HKEY_LOCAL_MACHINE_  = (HANDLE)(ULONG_PTR)0x80000002u;
const HANDLE HKEY_CURRENT_CONFIG_ = (HANDLE)(ULONG_PTR)0x80000005u;
typedef LONG (WINAPI *reg_create_t)(HANDLE, const WCHAR *, DWORD, WCHAR *, DWORD, DWORD, void *, HANDLE *, DWORD *);
typedef LONG (WINAPI *reg_open_t)(HANDLE, const WCHAR *, DWORD, DWORD, HANDLE *);
typedef LONG (WINAPI *reg_query_t)(HANDLE, const WCHAR *, DWORD *, DWORD *, BYTE *, DWORD *);
typedef LONG (WINAPI *reg_set_t)(HANDLE, const WCHAR *, DWORD, DWORD, const BYTE *, DWORD);
typedef LONG (WINAPI *reg_delval_t)(HANDLE, const WCHAR *);
typedef LONG (WINAPI *reg_deltree_t)(HANDLE, const WCHAR *);
typedef LONG (WINAPI *reg_enumk_t)(HANDLE, DWORD, WCHAR *, DWORD *, DWORD *, WCHAR *, DWORD *, void *);
typedef LONG (WINAPI *reg_close_t)(HANDLE);

LONG reg_open_or_create(HANDLE root, const std::string &path, DWORD access, bool open_existing, HANDLE *out)
{
    tt::U16 wp(path.c_str());
    *out = NULL;
    LONG r = open_existing
        ? ((reg_open_t)DEVENUM_CACHED_BUILTIN("advapi32", "RegOpenKeyExW"))(root, wp, 0, access, out)
        : ((reg_create_t)DEVENUM_CACHED_BUILTIN("advapi32", "RegCreateKeyExW"))(root, wp, 0, NULL, 0, access, NULL, out, NULL);
    if (r) *out = NULL;
    return r;
}
LONG reg_delete_tree(HANDLE root, const std::string &path)
{
    tt::U16 wp(path.c_str());
    return ((reg_deltree_t)DEVENUM_CACHED_BUILTIN("advapi32", "RegDeleteTreeW"))(root, wp);
}
void reg_prune_empty_enum_parents(const std::string &enum_path)
{
    size_t sl = enum_path.rfind('\\');
    if (sl != std::string::npos && sl > strlen("SYSTEM\\CurrentControlSet\\Enum\\")) {
        tt::U16 pp(enum_path.substr(0, sl).c_str());
        ((reg_deltree_t)DEVENUM_CACHED_BUILTIN("advapi32", "RegDeleteKeyW"))(HKEY_LOCAL_MACHINE_, pp);
    }
}
bool reg_read_val(HANDLE root, const std::string &path, const char *val_name, DWORD *type, std::vector<uint8_t> &out)
{
    HANDLE k = NULL;
    if (reg_open_or_create(root, path, 0x20019 /* KEY_READ */, true, &k) != 0) return false;
    tt::U16 wn(val_name);
    auto rq = (reg_query_t)DEVENUM_CACHED_BUILTIN("advapi32", "RegQueryValueExW");
    DWORD t = 0, sz = 0;
    bool ok = false;
    LONG r = rq(k, wn, NULL, &t, NULL, &sz);
    for (int tries = 0; tries < 4 && r == 0; tries++) {
        out.resize(sz);
        DWORD cap = sz;
        r = rq(k, wn, NULL, &t, cap ? out.data() : NULL, &cap);
        if (r == 0) { out.resize(cap); if (type) *type = t; ok = true; break; }
        if (r != 234 /* ERROR_MORE_DATA */) break;
        sz = cap;
        r = 0;
    }
    ((reg_close_t)DEVENUM_CACHED_BUILTIN("advapi32", "RegCloseKey"))(k);
    return ok;
}
LONG reg_delete_val(HANDLE root, const std::string &path, const char *val_name, bool *existed = nullptr)
{
    if (existed) *existed = false;
    tt::U16 wn(val_name);
    HANDLE k = NULL;
    LONG r = reg_open_or_create(root, path, 0x20006 /* KEY_WRITE */, true, &k);
    if (r == 2 || r == 3) return 0;   /* already absent */
    if (r) return r;
    r = ((reg_delval_t)DEVENUM_CACHED_BUILTIN("advapi32", "RegDeleteValueW"))(k, wn);
    ((reg_close_t)DEVENUM_CACHED_BUILTIN("advapi32", "RegCloseKey"))(k);
    if (r == 0 && existed) *existed = true;
    return r == 2 ? 0 : r;
}
LONG reg_write_val(HANDLE root, const std::string &path, const char *val_name, DWORD type, const BYTE *data, DWORD size)
{
    tt::U16 wn(val_name);
    HANDLE k = NULL;
    LONG r = reg_open_or_create(root, path, 0x20006 /* KEY_WRITE */, false, &k);
    if (r) return r;
    static const BYTE empty_byte = 0;
    r = ((reg_set_t)DEVENUM_CACHED_BUILTIN("advapi32", "RegSetValueExW"))(k, wn, 0, type, size ? data : &empty_byte, size);
    ((reg_close_t)DEVENUM_CACHED_BUILTIN("advapi32", "RegCloseKey"))(k);
    return r;
}
bool reg_is_string(DWORD t) { return t == 1 || t == 2 || t == 7; }
DEVPROPTYPE reg_to_devprop_type(DWORD rt)
{
    switch (rt) {
    case 1: case 2: return DEVPROP_TYPE_STRING;
    case 7: return DEVPROP_TYPE_STRING_LIST;
    case 4: return DEVPROP_TYPE_UINT32;
    case 3: return DEVPROP_TYPE_BINARY;
    default: return DEVPROP_TYPE_BINARY;
    }
}

/* ---- what a node is ---- */
struct Info {
    std::string desc, service, cls_name, mfg, bus_desc;
    GUID cls{}, bus{};
    std::vector<std::string> hwids, compat;
};
void node_info(const Node &n, Info &i)
{
    i.mfg = "(Standard system devices)";
    if (n.kind == K_ROOT) { i.desc = "Root"; i.cls = GUID_SYSTEM; i.cls_name = "System"; return; }
    if (n.kind == K_CUSTOM) {
        i.mfg.clear();
        i.desc = n.custom_desc;
        i.cls = n.custom_cls;
        for (auto &c : classes) if (tt_guid_eq(c.guid, n.custom_cls)) { i.cls_name = c.name; break; }
        return;
    }
    if (n.kind == K_ADAPTER && n.adapter) {
        const tt_display_adapter &a = *n.adapter;
        std::string v = fmt("PCI\\VEN_%04X", a.ven), vd = v + fmt("&DEV_%04X", a.dev), cc = fmt("&CC_%06X", a.cls), cc4 = fmt("&CC_%04X", a.cls >> 8);
        i.desc = a.name; i.mfg = tt_display_driver_of(a).mfg; i.service = adapter_service(a.ven); i.bus_desc = a.name; i.bus = GUID_BUS_PCI;
        i.cls = GUID_DISPLAYCLASS; i.cls_name = "Display";
        i.hwids = { tt_display_adapter_hwid(a), vd + fmt("&SUBSYS_%04X%04X", a.sdev, a.sven), vd + cc, vd + cc4 };
        i.compat = { vd + fmt("&REV_%02X", a.rev), vd, v + cc, v + cc4, v, fmt("PCI\\CC_%06X", a.cls), fmt("PCI\\CC_%04X", a.cls >> 8) };
        return;
    }
    if ((n.kind == K_DISK || n.kind == K_NET) && n.hw) {
        const HwInfo &h = *n.hw;
        i.desc = h.desc; i.mfg = h.mfg; i.service = h.service; i.bus_desc = h.friendly; i.bus = h.bus;
        i.cls = h.cls; i.cls_name = n.kind == K_DISK ? "DiskDrive" : "Net";
        i.hwids = h.hwids; i.compat = h.compat;
        return;
    }
    if (n.kind == K_MONITOR && n.mon) {
        const tt_display_mon &m = *n.mon;
        i.desc = m.edid_ok ? "Generic PnP Monitor" : "Generic Non-PnP Monitor"; i.mfg = "(Standard monitor types)"; i.service = "monitor";
        i.cls = GUID_MONITORCLASS; i.cls_name = "Monitor"; i.bus = GUID_BUS_PCI;
        i.hwids = { std::string("MONITOR\\") + m.hwid };
        i.compat = { "*PNP09FF" };
        return;
    }
    if (n.kind == K_XUSB) {
        if (!n.joy) return;
        const tt_joy_info &j = *n.joy;
        i.cls = GUID_XNACOMPOSITE; i.cls_name = "XnaComposite"; i.service = "xusb22"; i.mfg = "Microsoft";
        if (n.coll >= 0) {   /* a HID pad: what xinputhid's node is on Windows */
            std::string base = n.id.substr(0, n.id.rfind('\\'));
            i.desc = "XINPUT compatible HID device"; i.bus = GUID_BUS_HID; i.bus_desc = j.name;
            i.hwids = { base, fmt("HID\\VID_%04X&PID_%04X&IG_00", j.vendor, j.product) };
            i.compat = { "HID_DEVICE_SYSTEM_GAME", "HID_DEVICE_UP:0001_U:0005", "HID_DEVICE" };
        } else {             /* a wired Xbox 360 pad's node (xusb22.inf) */
            i.desc = "Xbox 360 Controller for Windows"; i.bus = GUID_BUS_USB; i.bus_desc = j.name;
            i.hwids = { fmt("USB\\VID_%04X&PID_%04X&REV_%04X", j.vendor, j.product, j.version), fmt("USB\\VID_%04X&PID_%04X", j.vendor, j.product) };
            i.compat = { "USB\\MS_COMP_XUSB10", "USB\\Class_FF&SubClass_5D&Prot_01", "USB\\Class_FF&SubClass_5D", "USB\\Class_FF" };
        }
        return;
    }
    if (n.kind == K_PORT) {
        i.cls = GUID_PORTS; i.cls_name = "Ports"; i.service = "Serial"; i.mfg = "(Standard port types)";
        i.desc = "Communications Port"; i.bus_desc = fmt("Communications Port (COM%d)", n.dev);
        i.hwids = { "ACPI\\VEN_PNP&DEV_0501", "ACPI\\PNP0501", "*PNP0501" };
        return;
    }
    if (n.kind == K_USBDEV && n.usb) {
        const UsbDevInfo &u = *n.usb;
        i.bus = GUID_BUS_USB; i.cls = GUID_USBCLASS; i.cls_name = "USB"; i.service = "WINUSB";
        i.desc = u.product.empty() ? "USB Device" : u.product;
        i.mfg = u.mfg.empty() ? "(Standard USB devices)" : u.mfg;
        i.bus_desc = u.product;
        i.hwids = { fmt("USB\\VID_%04X&PID_%04X&REV_%04X", u.vid, u.pid, u.ver), fmt("USB\\VID_%04X&PID_%04X", u.vid, u.pid) };
        return;
    }
    tt_hid_dev *d = tt_hid_get(n.dev);
    if (!d) {
        if (n.kind == K_HID) {
            i.bus = GUID_BUS_HID;
            std::string base = n.id.substr(0, n.id.rfind('\\'));
            if (n.coll == 1) {
                i.cls = GUID_MOUSE; i.cls_name = "Mouse"; i.service = "mouhid"; i.desc = "HID-compliant mouse";
                i.hwids = { base + "&REV_0100", base };
                i.compat = { "HID_DEVICE_SYSTEM_MOUSE", "HID_DEVICE_UP:0001_U:0002", "HID_DEVICE" };
            } else if (n.coll == 2) {
                i.cls = GUID_KEYBOARD; i.cls_name = "Keyboard"; i.service = "kbdhid"; i.desc = "HID Keyboard Device";
                i.hwids = { base + "&REV_0100", base };
                i.compat = { "HID_DEVICE_SYSTEM_KEYBOARD", "HID_DEVICE_UP:0001_U:0006", "HID_DEVICE" };
            } else {
                i.cls = GUID_HIDCLASS; i.cls_name = "HIDClass"; i.desc = "HID-compliant device";
                i.hwids = { base + "&REV_0000", base };
                i.compat = { "HID_DEVICE_UP:0001_U:0000", "HID_DEVICE" };
            }
        } else if (n.kind == K_BUS) {
            i.cls = GUID_HIDCLASS; i.cls_name = "HIDClass"; i.bus = GUID_BUS_HID;
            i.desc = "HID Device";
            i.hwids = { n.id.substr(0, n.id.rfind('\\')) };
        }
        return;
    }
    std::string ifcls = fmt("Class_%02X&SubClass_%02X&Prot_%02X", d->if_class[0], d->if_class[1], d->if_class[2]);
    std::string ifcls2 = fmt("Class_%02X&SubClass_%02X", d->if_class[0], d->if_class[1]), ifcls3 = fmt("Class_%02X", d->if_class[0]);
    switch (n.kind) {
    case K_USBDEV:
        i.bus = GUID_BUS_USB; i.bus_desc = d->product;
        i.hwids = { fmt("USB\\VID_%04X&PID_%04X&REV_%04X", d->vid, d->pid, d->ver), fmt("USB\\VID_%04X&PID_%04X", d->vid, d->pid) };
        if (composite(d)) {
            i.desc = "USB Composite Device"; i.service = "usbccgp"; i.cls = GUID_USBCLASS; i.cls_name = "USB";
            i.compat = { "USB\\DevClass_00&SubClass_00&Prot_00", "USB\\DevClass_00&SubClass_00", "USB\\DevClass_00", "USB\\COMPOSITE" };
        } else {
            i.desc = "USB Input Device"; i.service = "HidUsb"; i.cls = GUID_HIDCLASS; i.cls_name = "HIDClass";
            i.compat = { "USB\\" + ifcls, "USB\\" + ifcls2, "USB\\" + ifcls3 };
        }
        break;
    case K_USBIF:
        i.bus = GUID_BUS_USB; i.bus_desc = d->product;
        i.desc = "USB Input Device"; i.service = "HidUsb"; i.cls = GUID_HIDCLASS; i.cls_name = "HIDClass";
        i.hwids = { fmt("USB\\VID_%04X&PID_%04X&REV_%04X&MI_%02X", d->vid, d->pid, d->ver, d->iface), fmt("USB\\VID_%04X&PID_%04X&MI_%02X", d->vid, d->pid, d->iface) };
        i.compat = { "USB\\" + ifcls, "USB\\" + ifcls2, "USB\\" + ifcls3 };
        break;
    case K_BT:
        i.bus = GUID_BUS_BT; i.bus_desc = d->product;
        i.desc = "Bluetooth HID Device"; i.service = "HidBth"; i.cls = GUID_HIDCLASS; i.cls_name = "HIDClass";
        i.hwids = { fmt("BTHENUM\\%s_VID&0002%04X_PID&%04X", BT_HID_UUID, d->vid, d->pid), fmt("BTHENUM\\%s_LOCALMFG&0000", BT_HID_UUID) };
        i.compat = { fmt("BTHENUM\\%s", BT_HID_UUID), "BTHENUM\\GENERIC" };
        break;
    case K_BUS:
        i.bus = GUID_BUS_HID; i.bus_desc = d->product;
        i.desc = d->bus == 0x18 ? "I2C HID Device" : "HID Device"; i.cls = GUID_HIDCLASS; i.cls_name = "HIDClass";
        i.hwids = { n.id.substr(0, n.id.rfind('\\')) };
        /* a root-enumerated device has hardware IDs only */
        if (d->bus == 0x18) i.compat = { "ACPI\\PNP0C50", "PNP0C50" };
        break;
    case K_HID: {
        tt_hid_coll *c = &d->coll[n.coll];
        std::string base = n.id.substr(0, n.id.rfind('\\'));
        std::string col = d->ncoll > 1 ? fmt("&Col%02d", n.coll + 1) : "";
        i.bus = GUID_BUS_HID;
        if (d->bus == 5) i.hwids = { base, fmt("HID\\VID_%04X&PID_%04X&REV_%04X%s", d->vid, d->pid, d->ver, col.c_str()), fmt("HID\\VID_%04X&PID_%04X%s", d->vid, d->pid, col.c_str()) };
        else i.hwids = { fmt("HID\\VID_%04X&PID_%04X&REV_%04X%s%s", d->vid, d->pid, d->ver, mi(d).c_str(), col.c_str()), base };
        const char *sys = nullptr;
        i.cls = GUID_HIDCLASS; i.cls_name = "HIDClass";
        if (c->usage_page == 1 && (c->usage == 4 || c->usage == 5 || c->usage == 8)) { sys = "HID_DEVICE_SYSTEM_GAME"; i.desc = "HID-compliant game controller"; }
        else if (c->usage_page == 1 && (c->usage == 6 || c->usage == 7)) { sys = "HID_DEVICE_SYSTEM_KEYBOARD"; i.desc = "HID Keyboard Device"; i.service = "kbdhid"; i.cls = GUID_KEYBOARD; i.cls_name = "Keyboard"; }
        else if (c->usage_page == 1 && (c->usage == 1 || c->usage == 2)) { sys = "HID_DEVICE_SYSTEM_MOUSE"; i.desc = "HID-compliant mouse"; i.service = "mouhid"; i.cls = GUID_MOUSE; i.cls_name = "Mouse"; }
        else if (c->usage_page == 0x0C) { sys = "HID_DEVICE_SYSTEM_CONSUMER"; i.desc = "HID-compliant consumer control device"; }
        else if (c->usage_page >= 0xFF00) i.desc = "HID-compliant vendor-defined device";
        else i.desc = "HID-compliant device";
        if (sys) i.compat.push_back(sys);
        i.compat.push_back(fmt("HID_DEVICE_UP:%04X_U:%04X", c->usage_page, c->usage));
        i.compat.push_back("HID_DEVICE");
        break;
    }
    default: break;
    }
}

/* the driver in a node's driver key: an adapter's its GPU's (tt_display_driver_of), a network adapter's its vendor's,
 * any other Windows' inbox driver of its class */
tt_display_driver node_driver(const Node &n)
{
    if (n.kind == K_ADAPTER && n.adapter) return tt_display_driver_of(*n.adapter);
    tt_display_driver d = inbox_driver(n.kind == K_ADAPTER ? "display.inf" : n.kind == K_MONITOR ? "monitor.inf" : n.kind == K_DISK ? "disk.inf" : "input.inf");
    if (n.kind == K_NET && n.hw) {   /* shortcut: Linux does not know the Windows driver's version and date: the inbox ones */
        if (!n.hw->mfg.empty()) d.provider = n.hw->mfg;
        d.inf = oem_inf(n.hw->service);
    }
    return d;
}
/* the node's number among the nodes of its setup class: its driver key (...\\Class\\{class}\\NNNN) */
int class_ordinal(int ni)
{
    uint32_t gen;
    {
        tt::SysvScopedLock l(nodes_lock);
        gen = classes_gen;
        if (nodes[ni].ordinal_gen == gen) return nodes[ni].ordinal;
    }
    Info mine; node_info(node_copy(ni), mine);
    int k = 0;
    for (int i = 0; i < ni; i++) { Info o; node_info(node_copy(i), o); if (tt_guid_eq(o.cls, mine.cls)) k++; }
    tt::SysvScopedLock l(nodes_lock);
    nodes[ni].ordinal = k; nodes[ni].ordinal_gen = gen;
    return k;
}
void seed_builtin_nodes()
{
    tt::SysvScopedLock sl(seed_lock);
    std::vector<std::pair<int, Node>> pending;
    {
        tt::SysvScopedLock l(nodes_lock);
        for (size_t i = 1; i < nodes.size(); i++)
            if (nodes[i].kind != K_CUSTOM && nodes[i].registered && !nodes[i].seeded_reg) {
                if (!tt::try_vec_grow(pending, pending.size() + 1u) ||
                    !tt::try_alloc_probe(nodes[i].id.size() + nodes[i].custom_desc.size() + 64u)) break;
                pending.push_back({ (int)i, nodes[i] });
            }
    }
    if (pending.empty()) return;
    tt_reg_system reg_sys_;
    auto write_sz = [](const std::string &path, const char *name, const std::string &val) {
        DWORD n = put_w(val, NULL, 0);
        std::vector<WCHAR> w(n);
        put_w(val, w.data(), n);
        reg_write_val(HKEY_LOCAL_MACHINE_, path, name, 1 /* REG_SZ */, (const BYTE *)w.data(), n * 2);
    };
    for (const auto &entry : pending) {
        int ni = entry.first;
        const Node &nd = entry.second;
        Info inf; node_info(nd, inf);
        std::string cls_s = guid_str(inf.cls);
        std::string drv = cls_s + fmt("\\%04d", class_ordinal(ni));
        std::string ep = "SYSTEM\\ControlSet001\\Enum\\" + nd.id;
        HANDLE tmp = NULL;
        if (!reg_open_or_create(HKEY_LOCAL_MACHINE_, ep + "\\Device Parameters", 0x20006, false, &tmp))
            ((reg_close_t)DEVENUM_CACHED_BUILTIN("advapi32", "RegCloseKey"))(tmp);
        if (nd.kind == K_PORT && nd.dev > 0)
            write_sz(ep + "\\Device Parameters", "PortName", fmt("COM%d", nd.dev));
        write_sz(ep, "Driver", drv);
        if (!inf.cls_name.empty()) write_sz(ep, "Class", inf.cls_name);
        write_sz(ep, "ClassGUID", cls_s);
        if (!inf.desc.empty()) write_sz(ep, "DeviceDesc", inf.desc);
        if (!inf.mfg.empty()) write_sz(ep, "Mfg", inf.mfg);
        std::string dp = "SYSTEM\\ControlSet001\\Control\\Class\\" + drv;
        tt_display_driver dd = node_driver(nd);
        write_sz(dp, "DriverDate", dd.date);
        reg_write_val(HKEY_LOCAL_MACHINE_, dp, "DriverDateData", 3 /* REG_BINARY */, (const BYTE *)&dd.date_ft, 8);
        write_sz(dp, "DriverVersion", dd.version);
        write_sz(dp, "DriverDesc", inf.desc.empty() ? "Generic Device" : inf.desc);
        write_sz(dp, "ProviderName", dd.provider);
        write_sz(dp, "InfPath", dd.inf);
        if (nd.kind == K_ADAPTER && nd.adapter && nd.adapter->pci && nd.adapter->ven == 0x1002) {
            write_sz(dp, "RadeonSoftwareEdition", "Adrenalin");
            write_sz(dp, "RadeonSoftwareVersion", tt_amd_software_version);
            write_sz(dp, "ReleaseVersion", tt_amd_driver_version);
        }
    }
    tt::SysvScopedLock l(nodes_lock);
    for (const auto &entry : pending)
        if ((size_t)entry.first < nodes.size()) nodes[entry.first].seeded_reg = true;
}

/* ---- unified device & class registry property tables ---- */
struct RegPropSpec { const char *name; DWORD reg_type; bool writable; ULONG devprop_pid; DEVPROPTYPE devprop_type; };
static const RegPropSpec dev_reg_specs[0x25] = {
    /* 0x00 DEVICEDESC */              { "DeviceDesc", 1, true, 2, 0 },
    /* 0x01 HARDWAREID */              { "HardwareID", 7, true, 3, 0 },
    /* 0x02 COMPATIBLEIDS */           { "CompatibleIDs", 7, true, 4, 0 },
    /* 0x03 unused */                  { nullptr, 0, false, 0, 0 },
    /* 0x04 SERVICE */                 { "Service", 1, true, 6, 0 },
    /* 0x05 unused */                  { nullptr, 0, false, 0, 0 },
    /* 0x06 unused */                  { nullptr, 0, false, 0, 0 },
    /* 0x07 CLASS */                   { "Class", 1, false, 9, 0 },
    /* 0x08 CLASSGUID */               { "ClassGUID", 1, true, 10, DEVPROP_TYPE_GUID },
    /* 0x09 DRIVER */                  { "Driver", 1, true, 11, 0 },
    /* 0x0A CONFIGFLAGS */             { "ConfigFlags", 4, true, 12, 0 },
    /* 0x0B MFG */                     { "Mfg", 1, true, 13, 0 },
    /* 0x0C FRIENDLYNAME */            { "FriendlyName", 1, true, 14, 0 },
    /* 0x0D LOCATION_INFORMATION */    { "LocationInformation", 1, true, 15, 0 },
    /* 0x0E PHYSICAL_DEVICE_OBJECT */  { nullptr, 1, false, 16, 0 },
    /* 0x0F CAPABILITIES */            { "Capabilities", 4, false, 17, 0 },
    /* 0x10 UI_NUMBER */               { "UINumber", 4, false, 18, 0 },
    /* 0x11 UPPERFILTERS */            { "UpperFilters", 7, true, 19, 0 },
    /* 0x12 LOWERFILTERS */            { "LowerFilters", 7, true, 20, 0 },
    /* 0x13 BUSTYPEGUID */             { nullptr, 3, false, 21, 0 },
    /* 0x14 LEGACYBUSTYPE */           { nullptr, 4, false, 22, 0 },
    /* 0x15 BUSNUMBER */               { nullptr, 4, false, 23, 0 },
    /* 0x16 ENUMERATOR_NAME */         { nullptr, 1, false, 24, 0 },
    /* 0x17 SECURITY */                { "Security", 3, true, 25, DEVPROP_TYPE_SECURITY_DESCRIPTOR },
    /* 0x18 SECURITY_SDS */            { "SecuritySDS", 1, true, 26, DEVPROP_TYPE_SECURITY_DESCRIPTOR_STRING },
    /* 0x19 DEVTYPE */                 { "DeviceType", 4, true, 27, 0 },
    /* 0x1A EXCLUSIVE */               { "Exclusive", 4, true, 28, DEVPROP_TYPE_BOOLEAN },
    /* 0x1B CHARACTERISTICS */         { "DeviceCharacteristics", 4, true, 29, 0 },
    /* 0x1C ADDRESS */                 { nullptr, 4, false, 30, 0 },
    /* 0x1D UI_NUMBER_DESC_FORMAT */   { "UINumberDescFormat", 1, true, 31, 0 },
    /* 0x1E DEVICE_POWER_DATA */       { nullptr, 3, false, 32, 0 },
    /* 0x1F REMOVAL_POLICY */          { nullptr, 4, false, 33, 0 },
    /* 0x20 REMOVAL_POLICY_HW_DEF */   { nullptr, 4, false, 34, 0 },
    /* 0x21 REMOVAL_POLICY_OVERRIDE */ { "RemovalPolicyOverride", 4, true, 35, 0 },
    /* 0x22 INSTALL_STATE */           { nullptr, 4, false, 36, 0 },
    /* 0x23 LOCATION_PATHS */          { nullptr, 7, false, 0, 0 },
    /* 0x24 BASE_CONTAINERID */        { nullptr, 1, false, 38, 0 },
};
static const RegPropSpec *class_reg_spec(DWORD spcrp)
{
    static const RegPropSpec specs[] = {
        { "UpperFilters", 7, true, 19, 0 },                                       /* 0x11 */
        { "LowerFilters", 7, true, 20, 0 },                                       /* 0x12 */
        { "Security", 3, true, 25, DEVPROP_TYPE_SECURITY_DESCRIPTOR },            /* 0x17 */
        { "SecuritySDS", 1, true, 26, DEVPROP_TYPE_SECURITY_DESCRIPTOR_STRING },  /* 0x18 */
        { "DeviceType", 4, true, 27, 0 },                                         /* 0x19 */
        { "Exclusive", 4, true, 28, DEVPROP_TYPE_BOOLEAN },                       /* 0x1A */
        { "Characteristics", 4, true, 29, 0 },                                    /* 0x1B */
    };
    switch (spcrp) {
    case 0x11: return &specs[0];
    case 0x12: return &specs[1];
    case 0x17: return &specs[2];
    case 0x18: return &specs[3];
    case 0x19: return &specs[4];
    case 0x1A: return &specs[5];
    case 0x1B: return &specs[6];
    default: return nullptr;
    }
}
std::string dev_reg_key_path(const Node &n) { return "SYSTEM\\CurrentControlSet\\Enum\\" + n.id; }
std::string class_reg_key_path(const GUID &cls, bool iface)
{
    return std::string(iface ? "SYSTEM\\CurrentControlSet\\Control\\DeviceClasses\\" : "SYSTEM\\CurrentControlSet\\Control\\Class\\") + guid_str(cls);
}
bool is_builtin_class(const GUID &cls, bool iface)
{
    if (!iface) {
        for (auto &c : classes) if (tt_guid_eq(c.guid, cls)) return true;
        return false;
    }
    for (auto *g : builtin_iface_classes) if (tt_guid_eq(*g, cls)) return true;
    return false;
}
/* Seed only Titania's built-in class/root keys; caller-created classes never bypass HKLM ACLs via tt_reg_system */
void seed_builtin_class_key(const GUID *cls, bool iface, const std::string &path)
{
    if (cls && !is_builtin_class(*cls, iface)) return;
    tt_reg_system reg_sys_;
    HANDLE tmp = NULL;
    if (!reg_open_or_create(HKEY_LOCAL_MACHINE_, path, 0x20006 /* KEY_WRITE */, false, &tmp))
        ((reg_close_t)DEVENUM_CACHED_BUILTIN("advapi32", "RegCloseKey"))(tmp);
}
bool class_exists(const GUID &cls, bool iface)
{
    if (is_builtin_class(cls, iface)) return true;
    if (iface) {
        tt::SysvScopedLock l(nodes_lock);
        for (auto &ci : custom_ifaces)
            if (ci.ni >= 0 && (size_t)ci.ni < nodes.size() && nodes[ci.ni].registered && tt_guid_eq(ci.cls, cls)) return true;
    }
    HANDLE k = NULL;
    if (reg_open_or_create(HKEY_LOCAL_MACHINE_, class_reg_key_path(cls, iface), 0x20019, true, &k) == 0) {
        ((reg_close_t)DEVENUM_CACHED_BUILTIN("advapi32", "RegCloseKey"))(k);
        return true;
    }
    return false;
}

/* ---- properties ---- */
struct Prop { DEVPROPTYPE type = 0; std::vector<uint8_t> d; };
struct DevPropKeyLess {
    bool operator()(const DEVPROPKEY &a, const DEVPROPKEY &b) const
    {
        int c = memcmp(&a.fmtid, &b.fmtid, sizeof(GUID));
        return c ? c < 0 : a.pid < b.pid;
    }
};
std::map<int, std::map<DEVPROPKEY, Prop, DevPropKeyLess>> dev_custom_props;
std::map<ULONG_PTR, std::map<DEVPROPKEY, Prop, DevPropKeyLess>> iface_custom_props;

bool valid_devprop_type_size(DEVPROPTYPE t, const BYTE *buf, DWORD size)
{
    if (t == DEVPROP_TYPE_EMPTY || t == 1 /* DEVPROP_TYPE_NULL */) return false;
    switch (t) {
    case DEVPROP_TYPE_SBYTE: case DEVPROP_TYPE_BYTE: case DEVPROP_TYPE_BOOLEAN: return size == 1;
    case DEVPROP_TYPE_INT16: case DEVPROP_TYPE_UINT16: return size == 2;
    case DEVPROP_TYPE_INT32: case DEVPROP_TYPE_UINT32: case DEVPROP_TYPE_FLOAT:
    case DEVPROP_TYPE_ERROR: case DEVPROP_TYPE_NTSTATUS: return size == 4;
    case DEVPROP_TYPE_INT64: case DEVPROP_TYPE_UINT64: case DEVPROP_TYPE_DOUBLE:
    case DEVPROP_TYPE_FILETIME: return size == 8;
    case DEVPROP_TYPE_GUID: return size == 16;
    case DEVPROP_TYPE_STRING: case DEVPROP_TYPE_SECURITY_DESCRIPTOR_STRING:
        return buf && size >= 2 && (size & 1) == 0 && buf[size - 2] == 0 && buf[size - 1] == 0;
    case DEVPROP_TYPE_STRING_LIST:
        if (!buf || size < 2 || (size & 1) != 0) return false;
        if (buf[size - 2] != 0 || buf[size - 1] != 0) return false;
        return size == 2 || (buf[size - 4] == 0 && buf[size - 3] == 0);
    case DEVPROP_TYPE_BINARY: case DEVPROP_TYPE_SECURITY_DESCRIPTOR:
        return buf != nullptr && size > 0;
    default: {
        DWORD base = t & 0x0FFFu, mod = t & 0xF000u;
        if (mod && mod != 0x1000u /* ARRAY */ && mod != 0x2000u /* LIST */) return false;
        if (base < 2u || base > 0x19u) return false;
        return buf != nullptr && size > 0;
    }
    }
}
void prop_wstr(Prop &p, const std::string &s, DEVPROPTYPE t = DEVPROP_TYPE_STRING)
{
    p.type = t;
    int n = tt_utf8_to_utf16(s.c_str(), (int)s.size(), NULL, 0);
    p.d.assign((size_t)(n + 1) * 2, 0);
    if (n) tt_utf8_to_utf16(s.c_str(), (int)s.size(), (WCHAR *)p.d.data(), n);
}
void prop_list(Prop &p, const std::vector<std::string> &l)
{
    std::string all;
    for (auto &s : l) { all += s; all.push_back('\0'); }
    prop_wstr(p, all, DEVPROP_TYPE_STRING_LIST);   /* the final NUL comes from prop_wstr */
}
template <typename T> void prop_val(Prop &p, DEVPROPTYPE t, T v) { p.type = t; p.d.resize(sizeof v); memcpy(p.d.data(), &v, sizeof v); }
GUID container_of(const tt_hid_dev *d)
{
    GUID g = { d->usb_hash, (WORD)d->vid, (WORD)d->pid, { 0x74, 0x74, (BYTE)(d->bus >> 8), (BYTE)d->bus, 'h', 'i', 'd', 0 } };
    if (d->evdev) memcpy((char *)&g + 12, "xusb", 4);   /* its XUSB device's */
    return g;
}
bool node_container_id(const Node &n, GUID &cid)
{
    if (n.kind == K_XUSB) {
        if (n.coll >= 0) {
            if (tt_hid_dev *d = tt_hid_get(n.coll)) { cid = container_of(d); return true; }
        }
        if (!n.joy) return false;
        cid = { fnv(n.id.c_str()), n.joy->vendor, n.joy->product,
                { 0x74, 0x74, (BYTE)(n.joy->bustype >> 8), (BYTE)n.joy->bustype, 'x', 'u', 's', 'b' } };
        return true;
    }
    cid = { 0, 0, 0, { 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF } };
    if ((n.kind == K_HID || n.kind == K_USBDEV || n.kind == K_USBIF || n.kind == K_BT || n.kind == K_BUS) &&
        n.dev >= 0) {
        if (tt_hid_dev *d = tt_hid_get(n.dev)) cid = container_of(d);
    }
    return true;
}
void reg_to_prop(const RegPropSpec &sp, DWORD rt, std::vector<uint8_t> &&rv, Prop &p)
{
    DEVPROPTYPE dt = sp.devprop_type ? sp.devprop_type : reg_to_devprop_type(rt);
    if (dt == DEVPROP_TYPE_BOOLEAN) {
        DWORD v = 0;
        if (rv.size() >= 4) memcpy(&v, rv.data(), 4);
        else if (!rv.empty()) v = rv[0];
        prop_val(p, DEVPROP_TYPE_BOOLEAN, (BYTE)(v ? 0xFF : 0));
        return;
    }
    if (dt == DEVPROP_TYPE_GUID && reg_is_string(rt) && rv.size() >= 2) {
        std::vector<WCHAR> w(rv.size() / 2 + 1, 0);
        memcpy(w.data(), rv.data(), (rv.size() / 2) * 2);
        GUID g{};
        if (parse_guid(w2s(w.data()), g)) { prop_val(p, DEVPROP_TYPE_GUID, g); return; }
    }
    p.type = dt;
    p.d = std::move(rv);
}
bool node_prop_impl(const Node &n, int ni, const DEVPROPKEY &k, Prop &p, bool check_reg)
{
    if (check_reg) {
        if (tt_cfgmgr_get_custom_devnode_prop(n.id.c_str(), &k.fmtid, k.pid, &p.type, &p.d))
            return true;
        tt::SysvScopedLock l(nodes_lock);
        auto it = dev_custom_props.find(ni);
        if (it != dev_custom_props.end()) {
            auto pit = it->second.find(k);
            if (pit != it->second.end()) { p = pit->second; return true; }
        }
    }
    Info i; node_info(n, i);
    const GUID &g = k.fmtid;
    if (tt_guid_eq(g, DEVPKEY_INSTANCEID) && k.pid == 256) { prop_wstr(p, n.id); return true; }
    if (tt_guid_eq(g, DEVPKEY_NAME_) && k.pid == 10) {
        /* Win11 HTREE\ROOT\0 does not expose DEVPKEY_NAME (returns CR_NO_SUCH_VALUE). */
        if (n.kind == K_ROOT || i.desc.empty()) return false;
        prop_wstr(p, i.desc); return true;
    }
    if (tt_guid_eq(g, DEVPKEY_DEVICE)) {
        if (check_reg) {
            /* check registry-backed overrides for writable DEVPKEY_Device_* properties first */
            for (DWORD sp = 0; sp < 0x25; sp++) {
                if (dev_reg_specs[sp].devprop_pid == k.pid && dev_reg_specs[sp].writable && dev_reg_specs[sp].name) {
                    DWORD rt = 0; std::vector<uint8_t> rv;
                    if (reg_read_val(HKEY_LOCAL_MACHINE_, dev_reg_key_path(n), dev_reg_specs[sp].name, &rt, rv)) {
                        reg_to_prop(dev_reg_specs[sp], rt, std::move(rv), p);
                        return true;
                    }
                    break;
                }
            }
        }
        switch (k.pid) {
        case 2: if (i.desc.empty()) return false; prop_wstr(p, i.desc); return true;
        case 3: if (i.hwids.empty()) return false; prop_list(p, i.hwids); return true;
        case 4: if (i.compat.empty()) return false; prop_list(p, i.compat); return true;
        case 6: if (i.service.empty()) return false; prop_wstr(p, i.service); return true;
        case 9: if (i.cls_name.empty()) return false; prop_wstr(p, i.cls_name); return true;
        case 10: prop_val(p, DEVPROP_TYPE_GUID, i.cls); return true;
        case 11: if (n.kind == K_CUSTOM) return false; prop_wstr(p, guid_str(i.cls) + fmt("\\%04d", class_ordinal(ni))); return true;
        case 12: if (n.kind == K_ROOT || n.kind == K_CUSTOM) return false; prop_val(p, DEVPROP_TYPE_UINT32, (ULONG)0); return true;
        case 13: if (i.mfg.empty()) return false; prop_wstr(p, i.mfg); return true;
        case 14:   /* FriendlyName: a monitor's EDID name, a disk's model */
            if (n.kind == K_DISK && n.hw && !n.hw->friendly.empty()) { prop_wstr(p, n.hw->friendly); return true; }
            if (n.kind != K_MONITOR || !n.mon || !n.mon->name[0]) return false;
            prop_wstr(p, n.mon->name); return true;
        case 16: if (n.kind == K_ROOT || n.kind == K_CUSTOM) return false; prop_wstr(p, fmt("\\Device\\%08x", ni + 1)); return true;
        case 17: if (n.kind == K_ROOT || n.kind == K_CUSTOM) return false; prop_val(p, DEVPROP_TYPE_UINT32, (ULONG)0); return true;
        case 21: if (n.kind == K_ROOT || n.kind == K_CUSTOM) return false; prop_val(p, DEVPROP_TYPE_GUID, i.bus); return true;
        case 22: if (n.kind == K_ROOT || n.kind == K_CUSTOM) return false; prop_val(p, DEVPROP_TYPE_UINT32, tt_guid_eq(i.bus, GUID_BUS_PCI) ? (ULONG)5 /* PCIBus */ : (ULONG)15 /* PNPBus */); return true;
        case 23: {
            if (n.kind == K_ROOT || n.kind == K_CUSTOM) return false;
            ULONG bn = (n.kind == K_ADAPTER && n.adapter && n.adapter->pci) ? (ULONG)n.adapter->pci_bus
                     : (n.kind == K_NET && n.hw && n.hw->has_pci) ? n.hw->pci_bus : 0u;
            prop_val(p, DEVPROP_TYPE_UINT32, bn);
            return true;
        }
        case 24: prop_wstr(p, n.id.substr(0, n.id.find('\\'))); return true;
        case 30: {
            if (n.kind == K_ROOT || n.kind == K_CUSTOM) return false;
            ULONG addr = (n.kind == K_ADAPTER && n.adapter && n.adapter->pci) ? (ULONG)((n.adapter->pci_dev << 16) | (n.adapter->pci_func & 0xFFFFu))
                       : (n.kind == K_NET && n.hw && n.hw->has_pci) ? n.hw->pci_addr : 0u;
            prop_val(p, DEVPROP_TYPE_UINT32, addr);
            return true;
        }
        case 32: {
            if (n.kind == K_ROOT || n.kind == K_CUSTOM) return false;
            DWORD pd[14] = {};
            pd[0] = 56; pd[1] = 1 /* PowerDeviceD0 */;
            p.type = DEVPROP_TYPE_BINARY;
            p.d.assign((const uint8_t *)pd, (const uint8_t *)pd + sizeof pd);
            return true;
        }
        case 33: case 34: if (n.kind == K_ROOT || n.kind == K_CUSTOM) return false; prop_val(p, DEVPROP_TYPE_UINT32, (ULONG)1); return true;
        case 36: if (n.kind == K_ROOT || n.kind == K_CUSTOM) return false; prop_val(p, DEVPROP_TYPE_UINT32, (ULONG)0); return true;
        case 38: {
            if (n.kind == K_ROOT || n.kind == K_CUSTOM) return false;
            GUID cid{};
            if (!node_container_id(n, cid)) return false;
            prop_val(p, DEVPROP_TYPE_GUID, cid);
            return true;
        }
        }
        return false;
    }
    if (tt_guid_eq(g, DEVPKEY_RELATIONS)) {
        switch (k.pid) {
        case 2: if (!n.present) return false; prop_val(p, DEVPROP_TYPE_UINT32, (ULONG)0x0180200A); return true;
        case 3: if (!n.present) return false; prop_val(p, DEVPROP_TYPE_UINT32, (ULONG)0); return true;
        case 8: if (n.parent < 0) return false; prop_wstr(p, node_copy(n.parent).id); return true;
        case 9: {
            std::vector<std::string> kids;
            {
                tt::SysvScopedLock l(nodes_lock);
                for (auto &c : nodes)
                    if (c.parent == ni && c.registered && c.present) {
                        if (!tt::try_vec_grow(kids, kids.size() + 1u) || !tt::try_alloc_probe(c.id.size() + 1u)) break;
                        kids.push_back(c.id);
                    }
            }
            if (kids.empty()) return false;
            prop_list(p, kids); return true;
        }
        case 10: {
            if (n.parent < 0) return false;
            std::vector<std::string> sibs;
            {
                tt::SysvScopedLock l(nodes_lock);
                for (int j = 0; j < (int)nodes.size(); j++)
                    if (j != ni && nodes[j].parent == n.parent && nodes[j].registered && nodes[j].present) {
                        if (!tt::try_vec_grow(sibs, sibs.size() + 1u) || !tt::try_alloc_probe(nodes[j].id.size() + 1u)) break;
                        sibs.push_back(nodes[j].id);
                    }
            }
            if (sibs.empty()) return false;
            prop_list(p, sibs); return true;
        }
        }
        return false;
    }
    if (tt_guid_eq(g, DEVPKEY_MONITOR) && n.kind == K_MONITOR) {
        if (k.pid == 1) {
            struct { DWORD lo; LONG hi; } luid = { 0x54540001u, 0 };
            if (n.parent >= 0) {
                Node pa = node_copy(n.parent);
                if (pa.kind == K_ADAPTER && pa.adapter && (pa.adapter->luid_low || pa.adapter->luid_high)) {
                    luid.lo = pa.adapter->luid_low;
                    luid.hi = pa.adapter->luid_high;
                }
            }
            prop_val(p, DEVPROP_TYPE_UINT64, luid);
            return true;
        }   /* the D3DKMT/DISPLAYCONFIG adapter */
        if (k.pid == 2) { prop_val(p, DEVPROP_TYPE_UINT32, (ULONG)n.dev); return true; }   /* DISPLAYCONFIG target ID */
        return false;
    }
    if (tt_guid_eq(g, DEVPKEY_CONTAINER) && k.pid == 2 && n.kind != K_ADAPTER && n.kind != K_MONITOR && n.kind != K_CUSTOM) {
        GUID cid{};
        if (!node_container_id(n, cid)) return false;
        prop_val(p, DEVPROP_TYPE_GUID, cid);
        return true;
    }
    if (tt_guid_eq(g, DEVPKEY_DRIVER) && n.kind != K_ROOT && n.kind != K_CUSTOM) {
        std::string drv_key = "SYSTEM\\ControlSet001\\Control\\Class\\" + guid_str(i.cls) + fmt("\\%04d", class_ordinal(ni));
        auto read_drv_str = [&](const char *val, const std::string &def) -> bool {
            DWORD rt = 0; std::vector<uint8_t> rv;
            if (reg_read_val(HKEY_LOCAL_MACHINE_, drv_key, val, &rt, rv) && reg_is_string(rt) && !rv.empty()) {
                p.type = DEVPROP_TYPE_STRING; p.d = std::move(rv); return true;
            }
            prop_wstr(p, def); return true;
        };
        tt_display_driver drv = node_driver(n);
        switch (k.pid) {
        case 2: {
            uint64_t ft = drv.date_ft;
            DWORD rt = 0; std::vector<uint8_t> rv;
            if (reg_read_val(HKEY_LOCAL_MACHINE_, drv_key, "DriverDateData", &rt, rv) && rv.size() == 8)
                memcpy(&ft, rv.data(), 8);
            prop_val(p, DEVPROP_TYPE_FILETIME, ft);
            return true;
        }
        case 3: return read_drv_str("DriverVersion", drv.version);
        case 4: return read_drv_str("DriverDesc", i.desc.empty() ? "Generic Device" : i.desc);
        case 5: return read_drv_str("InfPath", drv.inf);
        case 8: return read_drv_str("MatchingDeviceId", !i.hwids.empty() ? i.hwids[0] : (n.kind == K_ADAPTER ? "root\\basicdisplay" : n.id));
        case 9: return read_drv_str("ProviderName", drv.provider);
        }
        return false;
    }
    if (tt_guid_eq(g, DEVPKEY_BUSDESC) && k.pid == 4 && !i.bus_desc.empty() && n.kind != K_HID) { prop_wstr(p, i.bus_desc); return true; }
    return false;
}
bool node_prop(int ni, const DEVPROPKEY &k, Prop &p) { return node_prop_impl(node_copy(ni), ni, k, p, true); }
bool iface_prop_ref(const IfaceRef &ir, const DEVPROPKEY &k, Prop &p)
{
    {
        tt::SysvScopedLock l(nodes_lock);
        auto it = iface_custom_props.find(ir.token);
        if (it != iface_custom_props.end()) {
            auto pit = it->second.find(k);
            if (pit != it->second.end()) { p = pit->second; return true; }
        }
    }
    Node n = node_copy(ir.ni);
    const GUID &g = k.fmtid;
    if (tt_guid_eq(g, DEVPKEY_INSTANCEID) && k.pid == 256) { prop_wstr(p, n.id); return true; }
    if (tt_guid_eq(g, DEVPKEY_IFACE) && k.pid == 3) { prop_val(p, DEVPROP_TYPE_BOOLEAN, (BYTE)(ir.active ? 0xFF : 0)); return true; }
    if (tt_guid_eq(g, DEVPKEY_IFACE) && k.pid == 4) { prop_val(p, DEVPROP_TYPE_GUID, ir.cls); return true; }
    if (tt_guid_eq(g, DEVPKEY_CONTAINER) && k.pid == 2) {
        GUID cid{};
        if (!node_container_id(n, cid)) return false;
        prop_val(p, DEVPROP_TYPE_GUID, cid);
        return true;
    }
    if (n.kind != K_HID || !tt_guid_eq(ir.cls, GUID_DEVINTERFACE_HID)) return false;
    tt_hid_dev *d = tt_hid_get(n.dev);
    if (tt_guid_eq(g, DEVPKEY_IFACE_HID)) {
        if (!d) {
            switch (k.pid) {
            case 2: prop_val(p, DEVPROP_TYPE_UINT16, (USHORT)1); return true;
            case 3: prop_val(p, DEVPROP_TYPE_UINT16, (USHORT)0); return true;
            case 4: prop_val(p, DEVPROP_TYPE_BOOLEAN, (BYTE)0xFF); return true;
            case 5: case 6: case 7: prop_val(p, DEVPROP_TYPE_UINT16, (USHORT)0); return true;
            }
            return false;
        }
        tt_hid_coll *c = &d->coll[n.coll];
        switch (k.pid) {
        case 2: prop_val(p, DEVPROP_TYPE_UINT16, (USHORT)c->usage_page); return true;
        case 3: prop_val(p, DEVPROP_TYPE_UINT16, (USHORT)c->usage); return true;
        case 4: { char node[512]; bool ro = !tt_hid_copy_node(n.dev, node, sizeof node) || access(node, W_OK); prop_val(p, DEVPROP_TYPE_BOOLEAN, (BYTE)(ro ? 0xFF : 0)); return true; }
        case 5: prop_val(p, DEVPROP_TYPE_UINT16, (USHORT)d->vid); return true;
        case 6: prop_val(p, DEVPROP_TYPE_UINT16, (USHORT)d->pid); return true;
        case 7: prop_val(p, DEVPROP_TYPE_UINT16, (USHORT)d->ver); return true;
        }
    }
    return false;
}
DWORD class_reg_prop_get(const GUID &cls, DWORD spcrp, DWORD *type, BYTE *buf, DWORD cap, DWORD *req, bool wide);
bool class_prop(const GUID &cls, bool iface, const DEVPROPKEY &k, Prop &p)
{
    if (!iface) {
        for (auto &c : classes) {
            if (!tt_guid_eq(c.guid, cls)) continue;
            if (tt_guid_eq(k.fmtid, DEVPKEY_CLASS_NAME) && k.pid == 2) { prop_wstr(p, c.desc); return true; }
            if (tt_guid_eq(k.fmtid, DEVPKEY_CLASS_NAME) && k.pid == 3) { prop_wstr(p, c.name); return true; }
            if (tt_guid_eq(k.fmtid, DEVPKEY_NAME_) && k.pid == 10) { prop_wstr(p, c.desc); return true; }
            if (tt_guid_eq(cls, GUID_HIDCLASS)) {
                if (tt_guid_eq(k.fmtid, DEVPKEY_CLASS_NAME) && k.pid == 7 /* NoInstallClass */) {
                    prop_val(p, DEVPROP_TYPE_BOOLEAN, (BYTE)0xFF);
                    return true;
                }
                if (tt_guid_eq(k.fmtid, DEVPKEY_CLASS_NAME) && k.pid == 12 /* IconPath */) {
                    prop_wstr(p, "%SystemRoot%\\System32\\setupapi.dll,-24");
                    p.type = DEVPROP_TYPE_STRING_LIST;
                    p.d.push_back(0); p.d.push_back(0);
                    return true;
                }
                if (tt_guid_eq(k.fmtid, DEVPKEY_CLASS_NAME) && k.pid == 4 /* Icon */) {
                    prop_wstr(p, "-24");
                    return true;
                }
                if (tt_guid_eq(k.fmtid, DEVPKEY_CLASS_NAME) && k.pid == 13 /* LowerLogoVersion */) {
                    prop_wstr(p, "5.2");
                    return true;
                }
            }
            break;
        }
        if (tt_guid_eq(k.fmtid, DEVPKEY_CLASS_REG)) {
            static const DWORD spcrps[] = { 0x11, 0x12, 0x17, 0x18, 0x19, 0x1A, 0x1B };
            for (DWORD sp : spcrps) {
                const RegPropSpec *rs = class_reg_spec(sp);
                if (rs && rs->devprop_pid == k.pid) {
                    DWORD rt = 0, req = 0;
                    DWORD err = class_reg_prop_get(cls, sp, &rt, nullptr, 0, &req, true);
                    if (err == ERROR_INSUFFICIENT_BUFFER || err == 0) {
                        std::vector<uint8_t> rv;
                        if (tt_sized_read(req, ERROR_INSUFFICIENT_BUFFER, [&](DWORD &n) { rv.resize(n); return class_reg_prop_get(cls, sp, &rt, rv.empty() ? nullptr : rv.data(), n, &n, true); }) == 0) {
                            rv.resize(req);
                            reg_to_prop(*rs, rt, std::move(rv), p);
                            return true;
                        }
                    }
                    break;
                }
            }
        }
    }
    return false;
}
std::vector<DEVPROPKEY> collect_node_prop_keys(int ni)
{
    static const DEVPROPKEY cand[] = {
        { DEVPKEY_DEVICE, 2 }, { DEVPKEY_DEVICE, 3 }, { DEVPKEY_DEVICE, 4 }, { DEVPKEY_DEVICE, 6 },
        { DEVPKEY_DEVICE, 9 }, { DEVPKEY_DEVICE, 10 }, { DEVPKEY_DEVICE, 11 }, { DEVPKEY_DEVICE, 12 },
        { DEVPKEY_DEVICE, 13 }, { DEVPKEY_DEVICE, 14 }, { DEVPKEY_DEVICE, 15 }, { DEVPKEY_DEVICE, 16 },
        { DEVPKEY_DEVICE, 17 }, { DEVPKEY_DEVICE, 19 }, { DEVPKEY_DEVICE, 20 }, { DEVPKEY_DEVICE, 21 },
        { DEVPKEY_DEVICE, 22 }, { DEVPKEY_DEVICE, 23 }, { DEVPKEY_DEVICE, 24 }, { DEVPKEY_DEVICE, 25 },
        { DEVPKEY_DEVICE, 26 }, { DEVPKEY_DEVICE, 27 }, { DEVPKEY_DEVICE, 28 }, { DEVPKEY_DEVICE, 29 },
        { DEVPKEY_DEVICE, 30 }, { DEVPKEY_DEVICE, 31 }, { DEVPKEY_DEVICE, 32 }, { DEVPKEY_DEVICE, 33 },
        { DEVPKEY_DEVICE, 34 }, { DEVPKEY_DEVICE, 35 }, { DEVPKEY_DEVICE, 36 }, { DEVPKEY_DEVICE, 38 },
        { DEVPKEY_INSTANCEID, 256 }, { DEVPKEY_NAME_, 10 },
        { DEVPKEY_RELATIONS, 2 }, { DEVPKEY_RELATIONS, 3 }, { DEVPKEY_RELATIONS, 8 }, { DEVPKEY_RELATIONS, 9 },
        { DEVPKEY_DRIVER, 2 }, { DEVPKEY_DRIVER, 3 }, { DEVPKEY_DRIVER, 4 }, { DEVPKEY_DRIVER, 5 }, { DEVPKEY_DRIVER, 9 },
        { DEVPKEY_MONITOR, 1 }, { DEVPKEY_MONITOR, 2 },
        { DEVPKEY_CONTAINER, 2 }, { DEVPKEY_BUSDESC, 4 },
    };
    std::vector<DEVPROPKEY> out;
    Prop tmp;
    for (const auto &k : cand) if (node_prop(ni, k, tmp)) out.push_back(k);
    {
        tt::SysvScopedLock l(nodes_lock);
        auto it = dev_custom_props.find(ni);
        if (it != dev_custom_props.end()) {
            for (const auto &kv : it->second) {
                bool seen = false;
                for (const auto &e : out) if (tt_guid_eq(e.fmtid, kv.first.fmtid) && e.pid == kv.first.pid) { seen = true; break; }
                if (!seen) {
                    if (!tt::try_vec_grow(out, out.size() + 1u)) break;
                    out.push_back(kv.first);
                }
            }
        }
    }
    {
        Node n = node_copy(ni);
        tt_cfgmgr_collect_custom_devnode_prop_keys(
            n.id.c_str(),
            [](void *ctx, const void *fmtid_16, DWORD pid) {
                auto *vec = static_cast<std::vector<DEVPROPKEY> *>(ctx);
                DEVPROPKEY k{};
                memcpy(&k.fmtid, fmtid_16, sizeof(k.fmtid));
                k.pid = pid;
                for (const auto &e : *vec)
                    if (tt_guid_eq(e.fmtid, k.fmtid) && e.pid == k.pid) return;
                vec->push_back(k);
            },
            &out);
    }
    return out;
}
std::vector<DEVPROPKEY> collect_iface_prop_keys(const IfaceRef &ir)
{
    static const DEVPROPKEY cand[] = {
        { DEVPKEY_IFACE, 3 }, { DEVPKEY_INSTANCEID, 256 }, { DEVPKEY_IFACE, 4 }, { DEVPKEY_CONTAINER, 2 },
        { DEVPKEY_IFACE_HID, 2 }, { DEVPKEY_IFACE_HID, 3 }, { DEVPKEY_IFACE_HID, 4 },
        { DEVPKEY_IFACE_HID, 5 }, { DEVPKEY_IFACE_HID, 6 }, { DEVPKEY_IFACE_HID, 7 },
    };
    std::vector<DEVPROPKEY> out;
    Prop tmp;
    for (const auto &k : cand) if (iface_prop_ref(ir, k, tmp)) out.push_back(k);
    {
        tt::SysvScopedLock l(nodes_lock);
        auto it = iface_custom_props.find(ir.token);
        if (it != iface_custom_props.end()) {
            for (const auto &kv : it->second) {
                bool seen = false;
                for (const auto &e : out) if (tt_guid_eq(e.fmtid, kv.first.fmtid) && e.pid == kv.first.pid) { seen = true; break; }
                if (!seen) {
                    if (!tt::try_vec_grow(out, out.size() + 1u)) break;
                    out.push_back(kv.first);
                }
            }
        }
    }
    return out;
}
std::vector<DEVPROPKEY> collect_class_prop_keys(const GUID &cls, bool iface)
{
    static const DEVPROPKEY cand[] = {
        { DEVPKEY_CLASS_NAME, 3 }, { DEVPKEY_CLASS_NAME, 2 },
        { DEVPKEY_CLASS_REG, 25 },
        { DEVPKEY_CLASS_NAME, 7 }, { DEVPKEY_CLASS_NAME, 12 },
        { DEVPKEY_NAME_, 10 },
        { DEVPKEY_CLASS_REG, 26 },
        { DEVPKEY_CLASS_NAME, 4 }, { DEVPKEY_CLASS_NAME, 13 },
        { DEVPKEY_CLASS_REG, 19 }, { DEVPKEY_CLASS_REG, 20 },
        { DEVPKEY_CLASS_REG, 27 }, { DEVPKEY_CLASS_REG, 28 }, { DEVPKEY_CLASS_REG, 29 },
    };
    std::vector<DEVPROPKEY> out;
    Prop tmp;
    for (const auto &k : cand) if (class_prop(cls, iface, k, tmp)) out.push_back(k);
    return out;
}

/* Validate and normalize caller bytes for a registry property write (wide UTF-16LE storage) */
DWORD prep_reg_prop_bytes(DWORD reg_type, const BYTE *buf, DWORD size, bool wide, std::vector<uint8_t> &d)
{
    if (size && !buf) return ERROR_INVALID_USER_BUFFER;
    if (reg_type == 4 && size != 4) return ERROR_INVALID_DATA;
    if (reg_is_string(reg_type)) {
        if (wide && (size & 1)) return ERROR_INVALID_DATA;
        if (!wide && size > (DWORD)INT_MAX) return ERROR_INVALID_DATA;
    }
    if (size && !tt_mem_readable(buf, size)) return ERROR_INVALID_USER_BUFFER;
    if (reg_type == 4) {
        d.assign(buf, buf + 4);
        return 0;
    }
    if (reg_is_string(reg_type)) {
        if (wide) {
            size_t need = 0;
            if (!tt::checked_add((size_t)size, (size_t)4u, &need) ||
                need > d.max_size() || !tt::try_alloc_probe(need))
                return ERROR_NOT_ENOUGH_MEMORY;
            d.clear();
            if (d.capacity() < need) std::vector<uint8_t>().swap(d);
            d.reserve(need);
            if (size) d.assign(buf, buf + size);
        } else if (size > 0) {
            bool oom = false;
            d = acp_to_u16_bytes(buf, size, &oom);
            if (d.empty()) return oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_DATA;
            size_t need = 0;
            if (!tt::checked_add(d.size(), (size_t)4u, &need) ||
                need > d.max_size() || (need > d.capacity() && !tt::try_alloc_probe(need)))
                return ERROR_NOT_ENOUGH_MEMORY;
            d.reserve(need);
        } else {
            d.clear();
        }
        if (reg_type == 7 /* REG_MULTI_SZ */) {
            if (d.size() < 2) {
                d.push_back(0); d.push_back(0);
            } else if (d.size() == 2) {
                if (d[0] != 0 || d[1] != 0) d.insert(d.end(), 4, 0);
            } else {
                bool last_nul = (d[d.size() - 2] == 0 && d[d.size() - 1] == 0);
                bool prev_nul = (d[d.size() - 4] == 0 && d[d.size() - 3] == 0);
                if (!last_nul) d.insert(d.end(), 4, 0);
                else if (!prev_nul) d.insert(d.end(), 2, 0);
            }
        } else {
            if (d.size() < 2 || d[d.size() - 2] != 0 || d[d.size() - 1] != 0) {
                d.push_back(0); d.push_back(0);
            }
        }
        return 0;
    }
    if (size) {
        if ((size_t)size > d.max_size() || !tt::try_alloc_probe(size)) return ERROR_NOT_ENOUGH_MEMORY;
        d.clear();
        if (d.capacity() < (size_t)size) std::vector<uint8_t>().swap(d);
        d.assign(buf, buf + size);
    } else {
        d.clear();
    }
    return 0;
}
/* Unified device registry property get/set (spdrp is 0-based SPDRP_*; CM_DRP_* = SPDRP_* + 1).
 * Returns Win32 error (0 = success, ERROR_INVALID_REG_PROPERTY, ERROR_INVALID_DATA, ERROR_INSUFFICIENT_BUFFER,
 * ERROR_INVALID_USER_BUFFER, ERROR_ACCESS_DENIED, ERROR_INVALID_PARAMETER). */
DWORD dev_reg_prop_get(int ni, DWORD spdrp, DWORD *type, BYTE *buf, DWORD cap, DWORD *req, bool wide)
{
    if (spdrp >= 0x25) return ERROR_INVALID_REG_PROPERTY;
    if (!buf && cap) return ERROR_INVALID_USER_BUFFER;
    if ((type && !tt_mem_writable(type, sizeof(DWORD))) || (req && !tt_mem_writable(req, sizeof(DWORD)))) return ERROR_INVALID_USER_BUFFER;
    const RegPropSpec &sp = dev_reg_specs[spdrp];
    DWORD rtype = 0;
    std::vector<uint8_t> data;
    bool have = false;
    Node n = node_copy(ni);
    if (n.kind == K_CUSTOM && !n.registered &&
        (spdrp == 0x0E || spdrp == 0x13 || spdrp == 0x14 || spdrp == 0x15 ||
         spdrp == 0x1E || spdrp == 0x1F || spdrp == 0x20 || spdrp == 0x22)) {
        return ERROR_NO_SUCH_DEVINST;
    }
    if (sp.name) have = reg_read_val(HKEY_LOCAL_MACHINE_, dev_reg_key_path(n), sp.name, &rtype, data);
    if (!have) {
        if (!sp.devprop_pid) return ERROR_INVALID_DATA;
        Prop p;
        DEVPROPKEY k = { DEVPKEY_DEVICE, sp.devprop_pid };
        if (!node_prop_impl(n, ni, k, p, false)) return ERROR_INVALID_DATA;
        if (p.type == DEVPROP_TYPE_GUID && sp.reg_type == 1 && p.d.size() == sizeof(GUID)) {
            GUID g; memcpy(&g, p.d.data(), sizeof g);
            Prop ps; prop_wstr(ps, guid_str(g));
            rtype = 1;
            data = std::move(ps.d);
        } else {
            rtype = p.type == DEVPROP_TYPE_STRING_LIST ? 7 : p.type == DEVPROP_TYPE_UINT32 ? 4 :
                    (p.type == DEVPROP_TYPE_GUID || p.type == DEVPROP_TYPE_BINARY) ? 3 : 1;
            data = std::move(p.d);
        }
    }
    if (!wide && reg_is_string(rtype)) {
        bool oom = false;
        data = u16_to_acp_bytes(data, &oom);
        if (oom) return ERROR_NOT_ENOUGH_MEMORY;
    }
    if (type) *type = rtype;
    if (req) *req = (DWORD)data.size();
    if (!buf || cap < data.size()) return ERROR_INSUFFICIENT_BUFFER;
    if (!data.empty()) {
        if (!tt_mem_writable(buf, data.size())) return ERROR_INVALID_USER_BUFFER;
        memcpy(buf, data.data(), data.size());
    }
    return 0;
}
DWORD dev_reg_prop_set(int ni, DWORD spdrp, const BYTE *buf, DWORD size, bool wide)
{
    if (spdrp >= 0x25 || !dev_reg_specs[spdrp].writable) return ERROR_INVALID_REG_PROPERTY;
    if (!buf && size) return ERROR_INVALID_PARAMETER;
    if (!tt_elevated) return ERROR_ACCESS_DENIED;
    const RegPropSpec &sp = dev_reg_specs[spdrp];
    Node n = node_copy(ni);
    DWORD res;
    if (!buf) {
        bool existed = false;
        res = (DWORD)reg_delete_val(HKEY_LOCAL_MACHINE_, dev_reg_key_path(n), sp.name, &existed);
        if (res == 0 && !existed) res = ERROR_INVALID_DATA;
    } else {
        std::vector<uint8_t> d;
        DWORD perr = prep_reg_prop_bytes(sp.reg_type, buf, size, wide, d);
        if (perr) return perr;
        res = (DWORD)reg_write_val(HKEY_LOCAL_MACHINE_, dev_reg_key_path(n), sp.name, sp.reg_type, d.data(), (DWORD)d.size());
    }
    if (res == 0 && sp.devprop_pid) {
        tt_cfgmgr_delete_custom_devnode_prop(n.id.c_str(), &DEVPKEY_DEVICE, sp.devprop_pid);
        tt::SysvScopedLock l(nodes_lock);
        auto it = dev_custom_props.find(ni);
        if (it != dev_custom_props.end()) {
            it->second.erase({ DEVPKEY_DEVICE, sp.devprop_pid });
            if (it->second.empty()) dev_custom_props.erase(it);
        }
    }
    return res;
}
void append_multisz_u16(std::vector<WCHAR> &out, const std::vector<uint8_t> &raw)
{
    size_t n = raw.size() / 2;
    size_t pos = 0;
    while (pos < n) {
        size_t start = pos;
        while (pos < n) {
            WCHAR ch;
            memcpy(&ch, raw.data() + pos * 2, 2);
            if (!ch) break;
            pos++;
        }
        if (pos == start) break;
        for (size_t i = start; i < pos; i++) {
            WCHAR ch;
            memcpy(&ch, raw.data() + i * 2, 2);
            out.push_back(ch);
        }
        out.push_back(0);
        if (pos < n) pos++;
    }
}
/* Read custom device property from Device Parameters (DIREG_DEV), with optional DICUSTOMDEVPROP_MERGE_MULTISZ */
DWORD dev_custom_prop_get(int ni, const std::string &prop_name, DWORD flags, DWORD *type, BYTE *buf, DWORD cap, DWORD *req, bool wide)
{
    if (flags & ~1u /* DICUSTOMDEVPROP_MERGE_MULTISZ */) return ERROR_INVALID_FLAGS;
    if (!buf && cap) return ERROR_INVALID_USER_BUFFER;
    if ((type && !tt_mem_writable(type, sizeof(DWORD))) || (req && !tt_mem_writable(req, sizeof(DWORD)))) return ERROR_INVALID_USER_BUFFER;
    Node n = node_copy(ni);
    std::string dev_path = "SYSTEM\\CurrentControlSet\\Enum\\" + n.id + "\\Device Parameters";
    DWORD rtype = 0;
    std::vector<uint8_t> data;
    bool have = reg_read_val(HKEY_LOCAL_MACHINE_, dev_path, prop_name.c_str(), &rtype, data);
    if (!have && n.kind == K_MONITOR && n.mon && n.mon->edid_ok && !strcasecmp(prop_name.c_str(), "EDID")) {
        rtype = 3 /* REG_BINARY */;
        data.assign(n.mon->edid, n.mon->edid + n.mon->edid_len);
        have = true;
    }
    if (flags & 1u /* DICUSTOMDEVPROP_MERGE_MULTISZ */) {
        Info info; node_info(n, info);
        std::vector<std::pair<HANDLE, std::string>> extras = {
            { HKEY_CURRENT_CONFIG_, dev_path },
            { HKEY_LOCAL_MACHINE_, class_reg_key_path(info.cls, false) + "\\Device Parameters" },
            { HKEY_LOCAL_MACHINE_, class_reg_key_path(info.cls, false) },
        };
        if (!have || rtype == 7 /* REG_MULTI_SZ */) {
            std::vector<WCHAR> merged;
            bool any_multi = false;
            if (have && rtype == 7) { append_multisz_u16(merged, data); any_multi = true; }
            for (const auto &src : extras) {
                DWORD et = 0;
                std::vector<uint8_t> ed;
                if (reg_read_val(src.first, src.second, prop_name.c_str(), &et, ed) && et == 7) {
                    append_multisz_u16(merged, ed);
                    any_multi = true;
                }
            }
            if (any_multi) {
                if (merged.empty()) merged.push_back(0);
                merged.push_back(0);
                rtype = 7;
                data.resize(merged.size() * 2);
                memcpy(data.data(), merged.data(), data.size());
                have = true;
            }
        }
    }
    if (!have) return ERROR_INVALID_DATA;
    if (!wide && reg_is_string(rtype)) {
        bool oom = false;
        data = u16_to_acp_bytes(data, &oom);
        if (oom) return ERROR_NOT_ENOUGH_MEMORY;
    }
    if (type) *type = rtype;
    if (req) *req = (DWORD)data.size();
    if (!buf || cap < data.size()) return ERROR_INSUFFICIENT_BUFFER;
    if (!data.empty()) {
        if (!tt_mem_writable(buf, data.size())) return ERROR_INVALID_USER_BUFFER;
        memcpy(buf, data.data(), data.size());
    }
    return 0;
}
/* Lookup setup class name / description from built-in table OR HKLM\SYSTEM\CurrentControlSet\Control\Class\{guid} */
bool lookup_class_name(const GUID &cls, bool desc, std::string &out, bool *key_exists = nullptr)
{
    for (auto &c : classes)
        if (tt_guid_eq(c.guid, cls)) {
            out = desc ? c.desc : c.name;
            if (key_exists) *key_exists = true;
            return true;
        }
    std::string kpath = class_reg_key_path(cls, false);
    HANDLE k = NULL;
    if (reg_open_or_create(HKEY_LOCAL_MACHINE_, kpath, 0x20019 /* KEY_READ */, true, &k) != 0) {
        if (key_exists) *key_exists = false;
        return false;
    }
    ((reg_close_t)DEVENUM_CACHED_BUILTIN("advapi32", "RegCloseKey"))(k);
    if (key_exists) *key_exists = true;
    DWORD rt = 0;
    std::vector<uint8_t> rv;
    if (reg_read_val(HKEY_LOCAL_MACHINE_, kpath, desc ? "" : "Class", &rt, rv) && reg_is_string(rt) && rv.size() >= 2) {
        std::vector<WCHAR> w(rv.size() / 2 + 1, 0);
        memcpy(w.data(), rv.data(), (rv.size() / 2) * 2);
        out = w2s(w.data());
        if (!out.empty()) return true;
    }
    if (desc && reg_read_val(HKEY_LOCAL_MACHINE_, kpath, "Class", &rt, rv) && reg_is_string(rt) && rv.size() >= 2) {
        std::vector<WCHAR> w(rv.size() / 2 + 1, 0);
        memcpy(w.data(), rv.data(), (rv.size() / 2) * 2);
        out = w2s(w.data());
        if (!out.empty()) return true;
    }
    return false;
}
/* Lookup setup class GUIDs matching name in built-in table and HKLM\SYSTEM\CurrentControlSet\Control\Class */
std::vector<GUID> lookup_class_guids_by_name(const std::string &name)
{
    std::vector<GUID> out;
    auto push_unique = [&](const GUID &g) {
        for (const auto &e : out) if (tt_guid_eq(e, g)) return;
        out.push_back(g);
    };
    for (auto &c : classes) if (!strcasecmp(c.name, name.c_str())) push_unique(c.guid);
    HANDLE root = NULL;
    if (reg_open_or_create(HKEY_LOCAL_MACHINE_, "SYSTEM\\CurrentControlSet\\Control\\Class", 0x20019 /* KEY_READ */, true, &root) == 0) {
        auto rek = (reg_enumk_t)DEVENUM_CACHED_BUILTIN("advapi32", "RegEnumKeyExW");
        if (rek) {
            for (DWORD idx = 0; ; idx++) {
                WCHAR sub[64];
                DWORD slen = 64;
                LONG r = rek(root, idx, sub, &slen, NULL, NULL, NULL, NULL);
                if (r != 0) break;
                GUID g{};
                std::string s = w2s(sub);
                if (!parse_guid(s, g)) continue;
                std::string cname;
                if (lookup_class_name(g, false, cname) && !strcasecmp(cname.c_str(), name.c_str())) push_unique(g);
            }
        }
        ((reg_close_t)DEVENUM_CACHED_BUILTIN("advapi32", "RegCloseKey"))(root);
    }
    return out;
}
/* Unified class registry property get/set (spcrp is 0-based SPCRP_*; CM_CRP_* = SPCRP_* + 1). */
DWORD class_reg_prop_get(const GUID &cls, DWORD spcrp, DWORD *type, BYTE *buf, DWORD cap, DWORD *req, bool wide)
{
    const RegPropSpec *sp = class_reg_spec(spcrp);
    if (!sp) return ERROR_INVALID_REG_PROPERTY;
    if (!buf && cap) return ERROR_INVALID_USER_BUFFER;
    if ((type && !tt_mem_writable(type, sizeof(DWORD))) || (req && !tt_mem_writable(req, sizeof(DWORD)))) return ERROR_INVALID_USER_BUFFER;
    if (!class_exists(cls, false)) return ERROR_KEY_DOES_NOT_EXIST;
    DWORD rtype = 0;
    std::vector<uint8_t> data;
    if (!reg_read_val(HKEY_LOCAL_MACHINE_, class_reg_key_path(cls, false), sp->name, &rtype, data)) {
        bool is_disp = tt_guid_eq(cls, GUID_DISPLAYCLASS);
        bool is_hid = tt_guid_eq(cls, GUID_HIDCLASS);
        bool is_sys = tt_guid_eq(cls, GUID_SYSTEM);
        if ((is_disp || is_hid || is_sys) && spcrp == 0x18 /* SPCRP_SECURITY_SDS */) {
            Prop ps; prop_wstr(ps, "D:P(A;;GA;;;SY)");
            rtype = 1; data = std::move(ps.d);
        } else if ((is_disp || is_hid || is_sys) && spcrp == 0x17 /* SPCRP_SECURITY */) {
            /* 0x30-byte self-relative SECURITY_DESCRIPTOR for D:P(A;;GA;;;SY) */
            static const uint8_t sd_sys[0x30] = {
                0x01,0x00,0x04,0x90, 0x00,0x00,0x00,0x00, 0x00,0x00,0x00,0x00, 0x00,0x00,0x00,0x00,
                0x14,0x00,0x00,0x00, 0x02,0x00,0x1c,0x00, 0x01,0x00,0x00,0x00, 0x00,0x00,0x14,0x00,
                0x00,0x00,0x00,0x10, 0x01,0x01,0x00,0x00, 0x00,0x00,0x00,0x05, 0x12,0x00,0x00,0x00,
            };
            rtype = 3; data.assign(sd_sys, sd_sys + sizeof sd_sys);
        } else if (is_disp && spcrp == 0x19 /* SPCRP_DEVTYPE */) {
            DWORD v = 0x23 /* FILE_DEVICE_VIDEO */;
            rtype = 4; data.assign((const uint8_t *)&v, (const uint8_t *)&v + 4);
        } else if (is_disp && spcrp == 0x1B /* SPCRP_CHARACTERISTICS */) {
            DWORD v = 0x100 /* FILE_DEVICE_SECURE_OPEN */;
            rtype = 4; data.assign((const uint8_t *)&v, (const uint8_t *)&v + 4);
        } else {
            return ERROR_INVALID_DATA;
        }
    }
    if (!wide && reg_is_string(rtype)) {
        bool oom = false;
        data = u16_to_acp_bytes(data, &oom);
        if (oom) return ERROR_NOT_ENOUGH_MEMORY;
    }
    if (type) *type = rtype;
    if (req) *req = (DWORD)data.size();
    if (!buf || cap < data.size()) return ERROR_INSUFFICIENT_BUFFER;
    if (!data.empty()) {
        if (!tt_mem_writable(buf, data.size())) return ERROR_INVALID_USER_BUFFER;
        memcpy(buf, data.data(), data.size());
    }
    return 0;
}
DWORD class_reg_prop_set(const GUID &cls, DWORD spcrp, const BYTE *buf, DWORD size, bool wide)
{
    const RegPropSpec *sp = class_reg_spec(spcrp);
    if (!sp) return ERROR_INVALID_REG_PROPERTY;
    if (!buf && size) return ERROR_INVALID_PARAMETER;
    if (!tt_elevated) return ERROR_ACCESS_DENIED;
    if (!class_exists(cls, false)) return ERROR_INVALID_CLASS;
    if (!buf) return (DWORD)reg_delete_val(HKEY_LOCAL_MACHINE_, class_reg_key_path(cls, false), sp->name);
    std::vector<uint8_t> d;
    DWORD perr = prep_reg_prop_bytes(sp->reg_type, buf, size, wide, d);
    if (perr) return perr;
    return (DWORD)reg_write_val(HKEY_LOCAL_MACHINE_, class_reg_key_path(cls, false), sp->name, sp->reg_type, d.data(), (DWORD)d.size());
}
}   /* namespace */

/* The vendor's driver for an AMD, NVIDIA or Intel GPU, with the version D3DKMT and DXCore report (TT_DISPLAY_DRIVER_VERSION);
 * any other GPU has what Windows gives a GPU without its vendor's driver, the inbox Microsoft Basic Display Adapter driver.
 * Bug: every GPU had that inbox driver's metadata (display.inf, 6-21-2006), on Windows the mark of a VM or a GPU without driver */
tt_display_driver tt_display_driver_of(const tt_display_adapter &a)
{
    static const struct { uint16_t ven; const char *name; } vendors[] = {
        { 0x1002, "Advanced Micro Devices, Inc." }, { 0x10DE, "NVIDIA" }, { 0x8086, "Intel Corporation" } };
    const uint64_t v = TT_DISPLAY_DRIVER_VERSION;
    for (const auto &x : vendors)
        if (a.pci && a.ven == x.ven) {
            /* Compute DriverDate once per process from current host UTC date so it never expires */
            struct drv_date { std::string reg, cim; uint64_t ft; };
            static const drv_date dt = [] {
                int64_t sec = tt_host_clock(CLOCK_REALTIME).sec;
                if (sec < 1767225600LL) sec = 1767225600LL; /* floor 2026-01-01 */
                int64_t days = sec / 86400LL, y = 2026;
                int mo = 1, dy = 1;
                tt_civil_from_days(days, &y, &mo, &dy);
                return drv_date{ fmt("%02d-%02d-%04lld", mo, dy, (long long)y),
                                 fmt("%04lld%02d%02d000000.000000-000", (long long)y, mo, dy),
                                 tt_unix_sec_to_ft100(days * 86400LL) };
            }();
            return { x.name, x.name, oem_inf(x.name),
                     fmt("%u.%u.%u.%u", (unsigned)(v >> 48), (unsigned)(v >> 32) & 0xFFFF, (unsigned)(v >> 16) & 0xFFFF, (unsigned)v & 0xFFFF),
                     dt.reg, dt.cim, dt.ft, v };
        }
    tt_display_driver d = inbox_driver("display.inf");
    d.mfg = "(Standard display types)";
    return d;
}
/* "SCSI\DISK&VEN_<vendor>&PROD_<model>\<instance>", upper case and blanks as '_' as Windows' instance IDs have them */
std::string tt_devenum_disk_id(const std::string &vendor, const std::string &model, const std::string &block)
{
    std::string id = "VEN_" + vendor + "&PROD_" + model;
    for (char &c : id) c = (unsigned char)c <= ' ' || (unsigned char)c > '~' || c == ',' || c == '\\' ? '_' : (char)toupper((unsigned char)c);
    return "SCSI\\DISK&" + id + "\\" + tt_fp::disk_instance(block);
}
/* a physical adapter (a device below /sys/class/net/<ifname> and a MAC address): its PCI function's IDs (a virtio NIC's device is
 * its child: device/..) or USB device's, the pci.ids names, the Linux driver as its service */
bool tt_devenum_nic(const std::string &ifname, tt_devenum_nic_info &out)
{
    if (tt_net::is_foreign_if(ifname)) return false;
    std::string base = "/sys/class/net/" + ifname;
    char *rp = realpath(tt_fp::host_path((base + "/device").c_str()).c_str(), nullptr);
    if (!rp) return false;
    free(rp);
    std::string mac = tt_fp::read_line(base + "/address");
    if (mac.empty() || mac == "00:00:00:00:00:00") return false;
    auto hex = [&](const std::string &f) { return (unsigned)strtoul(tt_fp::read_line(base + f).c_str(), nullptr, 16) & 0xFFFF; };
    unsigned ven = 0, dev = 0;
    std::string id = "PCI\\VEN_8086&DEV_0000";   /* neither (a platform device) */
    for (const char *d : { "/device/", "/device/../" }) {
        std::string ds = d;
        if (tt_fp::read_line(base + ds + "subsystem_vendor").empty()) continue;
        ven = hex(ds + "vendor"); dev = hex(ds + "device");
        id = fmt("PCI\\VEN_%04X&DEV_%04X&SUBSYS_%04X%04X&REV_%02X", ven, dev, hex(ds + "subsystem_device"), hex(ds + "subsystem_vendor"), hex(ds + "revision") & 0xFF);
        break;
    }
    if (!ven && !tt_fp::read_line(base + "/device/../idVendor").empty())
        id = fmt("USB\\VID_%04X&PID_%04X", hex("/device/../idVendor"), hex("/device/../idProduct"));
    out.instance_id = id + "\\" + tt_fp::hex(tt_fp::machine_hash(ifname.c_str()), 8);
    char vn[128] = "", dn[128] = "";
    if (ven) tt_pci_ids_names((uint16_t)ven, (uint16_t)dev, vn, sizeof vn, dn, sizeof dn);
    out.mfg = vn;
    out.desc = *dn ? dn : !ifname.compare(0, 2, "wl") ? "Wireless Network Adapter" : "Ethernet Adapter";
    out.service.clear();
    if (char *drv = realpath(tt_fp::host_path((base + "/device/driver").c_str()).c_str(), nullptr)) {
        const char *sl = strrchr(drv, '/');
        out.service = sl ? sl + 1 : drv;
        free(drv);
    }
    if (out.service.empty()) out.service = "e1dexpress";   /* no driver link: a non-empty ServiceName/SPDRP_SERVICE, as every Windows NIC has */
    return true;
}

std::string tt_devenum_iface_path(const std::string &id)
{
    int ni = find_id(id.c_str());
    if (ni < 0) { sync_nodes(); ni = find_id(id.c_str()); }
    return ni < 0 ? std::string() : iface_path(node_copy(ni));
}
int tt_devenum_driver_index(const std::string &id)
{
    int ni = find_id(id.c_str());
    if (ni < 0) { sync_nodes(); ni = find_id(id.c_str()); }
    return ni < 0 ? 0 : class_ordinal(ni);
}

/* On-demand PnP HKLM\SYSTEM\ControlSet001\Enum\* seeding (called by registry.cpp on first open of Enum\*
 * outside reg.lock, once per process). Pure sysfs/PCI enumeration: zero Wayland or DRM ioctl init. */
bool tt_devenum_ensure_pnp_registry()
{
    static bool done;
    static bool in_progress;
    static __thread bool busy;
    static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    static pthread_cond_t cv = PTHREAD_COND_INITIALIZER;
    if (__atomic_load_n(&done, __ATOMIC_ACQUIRE)) return true;
    if (busy) return false;
    auto pnp_unwind = [](void *p) {
        if (!p) return;
        tt::PlainLock l(mu);
        in_progress = false;
        pthread_cond_broadcast(&cv);
    };
    tt::UnwindUndo undo(nullptr, pnp_unwind, /*at_end=*/true);
    {
        tt::SysvScopedLock l(mu);
        while (in_progress && !__atomic_load_n(&done, __ATOMIC_ACQUIRE)) {
            if (tt_process_only_exiter()) return false;
            tt_cond_wait_look(&cv, &mu);
        }
        if (__atomic_load_n(&done, __ATOMIC_ACQUIRE)) return true;
        in_progress = true;
        undo.held((void *)1);
        tt_nosuspend_enter();
    }
    busy = true;
    {
        tt_reg_system reg_sys_;
        auto rq = (reg_query_t)DEVENUM_CACHED_BUILTIN("advapi32", "RegQueryValueExW");
        auto rs = (reg_set_t)DEVENUM_CACHED_BUILTIN("advapi32", "RegSetValueExW");
        auto rc = (reg_close_t)DEVENUM_CACHED_BUILTIN("advapi32", "RegCloseKey");
        auto put_missing_sz = [&](HANDLE k, const char *name, const std::string &val) {
            if (val.empty()) return;
            tt::U16 wn(name);
            if (!wn.c_str()) return;
            if (rq(k, wn, NULL, NULL, NULL, NULL) == 0) return;
            DWORD n = put_w(val, NULL, 0);
            std::vector<WCHAR> w;
            if (!tt::try_vec_grow(w, n)) return;
            w.resize(n);
            put_w(val, w.data(), n);
            rs(k, wn, 0, 1 /* REG_SZ */, (const BYTE *)w.data(), n * 2);
        };
        auto put_missing_multi = [&](HANDLE k, const char *name, const std::vector<std::string> &vals) {
            if (vals.empty()) return;
            tt::U16 wn(name);
            if (!wn.c_str()) return;
            if (rq(k, wn, NULL, NULL, NULL, NULL) == 0) return;
            std::vector<WCHAR> w;
            for (const auto &s : vals) {
                DWORD n = put_w(s, NULL, 0);
                size_t off = w.size(), next = 0;
                if (!tt::checked_add(off, (size_t)n, &next) || !tt::try_vec_grow(w, next)) return;
                w.resize(next);
                put_w(s, w.data() + off, n);
            }
            if (!tt::try_vec_grow(w, w.size() + 1u)) return;
            w.push_back(0);
            rs(k, wn, 0, 7 /* REG_MULTI_SZ */, (const BYTE *)w.data(), (DWORD)(w.size() * 2));
        };
        auto seed_node = [&](const std::string &inst_id, const std::string &cls, const std::string &cls_guid,
                             const std::string &desc, const std::string &mfg, const std::string &svc,
                             const std::vector<std::string> &hwids) {
            std::string ep = "SYSTEM\\ControlSet001\\Enum\\" + inst_id;
            HANDLE k = NULL, dp = NULL;
            if (reg_open_or_create(HKEY_LOCAL_MACHINE_, ep, 0x2001F /* KEY_READ|KEY_WRITE */, false, &k) != 0 || !k) return;
            put_missing_sz(k, "Class", cls);
            put_missing_sz(k, "ClassGUID", cls_guid);
            put_missing_sz(k, "DeviceDesc", desc);
            put_missing_sz(k, "Mfg", mfg);
            put_missing_sz(k, "Service", svc);
            put_missing_multi(k, "HardwareID", hwids);
            rc(k);
            if (reg_open_or_create(HKEY_LOCAL_MACHINE_, ep + "\\Device Parameters", 0x20006, false, &dp) == 0 && dp) rc(dp);
        };

        /* 1. PCI display adapters via unprivileged sysfs scan (no Wayland, no DRM ioctl) */
        auto read_sys = [](const std::string &p) -> std::string {
            FILE *f = fopen(p.c_str(), "re");
            if (!f) return "";
            std::string s;
            (void)tt_getline_str(f, s);
            fclose(f);
            while (!s.empty() && (s.back() == '\n' || s.back() == '\r' || s.back() == ' ')) s.pop_back();
            return s;
        };
        const char *dr = getenv("TITANIA_DRM_ROOT");
        std::string droot = (dr && *dr) ? dr : tt_fp::host_path("/sys/class/drm");
        std::vector<std::string> cards;
        if (DIR *d = opendir(droot.c_str())) {
            while (dirent *e = readdir(d)) {
                if (!strncmp(e->d_name, "card", 4) && e->d_name[4]) {
                    bool digits = true;
                    for (const char *p = e->d_name + 4; *p; p++)
                        if (!isdigit((unsigned char)*p)) { digits = false; break; }
                    if (digits) cards.push_back(e->d_name);
                }
            }
            closedir(d);
        }
        std::sort(cards.begin(), cards.end(), [](const std::string &a, const std::string &b) {
            return atoi(a.c_str() + 4) < atoi(b.c_str() + 4);
        });
        std::vector<std::string> seen_real;
        bool seeded_pci_gpu = false;
        std::string disp_guid = guid_str(GUID_DISPLAYCLASS);
        for (const auto &c : cards) {
            std::string dev = droot + "/" + c + "/device";
            std::string ven_s = read_sys(dev + "/vendor"), dev_s = read_sys(dev + "/device");
            if (ven_s.empty() || dev_s.empty()) continue;
            std::string cls_s = read_sys(dev + "/class");
            unsigned long cls = cls_s.empty() ? 0x030000UL : strtoul(cls_s.c_str(), nullptr, 16);
            if ((cls >> 16) != 0x03) continue;
            std::unique_ptr<char, decltype(&free)> rp_own(realpath(dev.c_str(), nullptr), free);
            const char *rp = rp_own.get();
            std::string key = rp ? rp : dev;
            if (std::find(seen_real.begin(), seen_real.end(), key) != seen_real.end()) continue;
            seen_real.push_back(key);
            tt_display_adapter a = {};
            a.pci = true;
            a.ven = (uint16_t)strtoul(ven_s.c_str(), nullptr, 16);
            a.dev = (uint16_t)strtoul(dev_s.c_str(), nullptr, 16);
            a.sven = (uint16_t)strtoul(read_sys(dev + "/subsystem_vendor").c_str(), nullptr, 16);
            a.sdev = (uint16_t)strtoul(read_sys(dev + "/subsystem_device").c_str(), nullptr, 16);
            a.rev = (uint8_t)strtoul(read_sys(dev + "/revision").c_str(), nullptr, 16);
            a.cls = (uint32_t)cls;
            a.hash = fnv(key.c_str());
            uint32_t dom = 0, bus = 0, slot = 0, fn = 0;
            bool have_bdf = tt_parse_pci_bdf(dev, rp, dom, bus, slot, fn);
            tt_display_gpu_name(true, have_bdf, dom, bus, slot, fn, a.ven, a.dev, a.vendor, sizeof a.vendor, a.name, sizeof a.name);
            const char *svc = adapter_service(a.ven);
            seed_node(tt_display_adapter_id(a), "Display", disp_guid, a.name, tt_display_driver_of(a).mfg, svc, { tt_display_adapter_hwid(a) });
            seeded_pci_gpu = true;
        }
        if (!seeded_pci_gpu) {
            tt_display_adapter a = {};
            a.ven = 0x1414; a.dev = 0x008C; a.cls = 0x030000; a.hash = 0x54540001;
            tt_display_gpu_name(false, false, 0, 0, 0, 0, 0, 0, a.vendor, sizeof a.vendor, a.name, sizeof a.name);
            seed_node(tt_display_adapter_id(a), "Display", disp_guid, a.name,
                      "(Standard display types)", "BasicDisplay", { tt_display_adapter_hwid(a) });
        }

        /* 2. Physical disks and NICs (sysfs only) */
        for (const tt_fp::disk &dk : tt_fp::physical_disks()) {
            HwInfo h = disk_hw(dk);
            seed_node(tt_devenum_disk_id(dk.vendor, dk.model, dk.name), "DiskDrive", guid_str(h.cls), h.desc, h.mfg, h.service, h.hwids);
        }
        if (DIR *nd = opendir(tt_fp::host_path("/sys/class/net").c_str())) {
            std::vector<std::pair<std::string, HwInfo>> nics;
            tt_devenum_nic_info ni;
            while (dirent *e = readdir(nd))
                if (e->d_name[0] != '.' && tt_devenum_nic(e->d_name, ni)) nics.push_back({ ni.instance_id, nic_hw(ni) });
            closedir(nd);
            std::sort(nics.begin(), nics.end(), [](const auto &x, const auto &y) { return x.first < y.first; });
            for (const auto &n : nics)
                seed_node(n.first, "Net", guid_str(n.second.cls), n.second.desc, n.second.mfg, n.second.service, n.second.hwids);
        }

        /* 3. Standard Win11 bus subtrees (ACPI, STORAGE\Volume, SWD\MMDEVAPI, ROOT\BASICDISPLAY, ROOT\VOLMGR) */
        std::string sys_guid = guid_str(GUID_SYSTEM);
        seed_node("ACPI\\PNP0A08\\0", "System", sys_guid, "PCI Express Root Complex", "(Standard system devices)", "pci", { "ACPI\\PNP0A08", "*PNP0A08" });
        seed_node("ACPI\\PNP0C08\\0", "System", sys_guid, "Microsoft ACPI-Compliant System", "Microsoft", "ACPI", { "ACPI\\PNP0C08", "*PNP0C08" });
        seed_node("STORAGE\\Volume\\{00000000-0000-0000-0000-000000000000}#0000000000100000", "Volume",
                  "{71a27cdd-812a-11d0-bec7-08002be2092f}", "Volume", "Microsoft", "volume", { "STORAGE\\Volume" });
        seed_node("SWD\\MMDEVAPI\\MicrosoftGSWavetableSynth", "SoftwareDevice",
                  "{62f9c741-b25a-46ce-b54c-9bccce08b6f2}", "Microsoft GS Wavetable Synth", "Microsoft", "", { "SWD\\MMDEVAPI" });
        seed_node("ROOT\\BASICDISPLAY\\0000", "System", sys_guid, "Microsoft Basic Display Driver",
                  "(Standard display types)", "BasicDisplay", { "ROOT\\BasicDisplay" });
        seed_node("ROOT\\VOLMGR\\0000", "System", sys_guid, "Volume Manager", "Microsoft", "volmgr", { "ROOT\\VOLMGR" });
    }
    busy = false;
    {
        tt::SysvScopedLock l(mu);
        __atomic_store_n(&done, true, __ATOMIC_RELEASE);
        in_progress = false;
        undo.end();
        pthread_cond_broadcast(&cv);
        tt_nosuspend_leave();
    }
    return true;
}

/* the joystick id of a present XUSB interface path ("\\?\usb#vid_..#..#{ec87f1e3-...}"), or false */
bool tt_winusb_path_lookup(const char *path, uint16_t *vid, uint16_t *pid, int *bus, int *dev,
                           std::string *syspath, std::string *product)
{
    want_usbdev(&GUID_DEVINTERFACE_USB_DEVICE);
    IfaceRef ir;
    if (!find_iface_ex(path, true, ir)) return false;
    Node n = node_copy(ir.ni);
    if (n.kind != K_USBDEV || !n.present || !n.usb) return false;
    if (vid) *vid = n.usb->vid;
    if (pid) *pid = n.usb->pid;
    if (bus) *bus = n.usb->bus;
    if (dev) *dev = n.usb->devnum;
    if (syspath) *syspath = n.usb->syspath;
    if (product) *product = n.usb->product;
    return true;
}

bool tt_xusb_path_lookup(const char *path, uint32_t *joy)
{
    int ni = find_iface(path, false);
    if (ni < 0 || !node_copy(ni).present) ni = find_iface(path, true);
    if (ni < 0) return false;
    Node n = node_copy(ni);
    if (n.kind != K_XUSB || !n.present) return false;
    *joy = (uint32_t)n.dev;
    return true;
}

bool tt_hid_path_lookup(const char *path, int *dev, int *coll)
{
    /* CONF-14: GetRawInputDeviceInfo(RIDI_DEVICENAME) for mouse/keyboard uses GUID_DEVINTERFACE_MOUSE
     * ({378de44c-...}) or GUID_DEVINTERFACE_KEYBOARD ({884b96c3-...}) while K_HID nodes are registered
     * under GUID_DEVINTERFACE_HID ({4d1e55b2-...}). Map those two interface GUIDs onto HID for lookup. */
    std::string mapped;
    const char *lookup = path;
    size_t plen = strlen(path);
    if (plen > 39 &&
        (!strcasecmp(path + plen - 39, "#{378de44c-56ef-11d1-bc8c-00a0c91405dd}") ||
         !strcasecmp(path + plen - 39, "#{884b96c3-56ef-11d1-bc8c-00a0c91405dd}"))) {
        mapped.assign(path, plen - 39);
        mapped += "#{4d1e55b2-f16f-11cf-88cb-001111000030}";
        lookup = mapped.c_str();
    }
    int ni = find_iface(lookup, false);
    if (ni < 0 || !node_copy(ni).present) {   /* maybe a name from raw input or DirectInput: they know the controllers already */
        want_xusb(&GUID_DEVINTERFACE_HID);
        ni = find_iface(lookup, true);
    }
    if (ni < 0 || node_copy(ni).kind != K_HID) {
        /* Fallback virtual mouse/keyboard paths emitted by user32_rawinput.cpp when no real mouse/kbd exists
         * (including under TITANIA_HID_ROOT where synthetic K_HID nodes are not seeded into SetupDi). */
        if (!strcasecmp(path, "\\\\?\\HID#VID_045E&PID_00CB#6&1a2b3c4d&0&0000#{378de44c-56ef-11d1-bc8c-00a0c91405dd}") ||
            !strcasecmp(path, "\\\\.\\HID#VID_045E&PID_00CB#6&1a2b3c4d&0&0000#{378de44c-56ef-11d1-bc8c-00a0c91405dd}")) {
            *dev = -1; *coll = 1; return true;
        }
        if (!strcasecmp(path, "\\\\?\\HID#VID_045E&PID_0750#6&1a2b3c4d&0&0000#{884b96c3-56ef-11d1-bc8c-00a0c91405dd}") ||
            !strcasecmp(path, "\\\\.\\HID#VID_045E&PID_0750#6&1a2b3c4d&0&0000#{884b96c3-56ef-11d1-bc8c-00a0c91405dd}")) {
            *dev = -1; *coll = 2; return true;
        }
        return false;
    }
    Node n = node_copy(ni);
    if (!n.present) return false;
    *dev = n.dev; *coll = n.coll;
    return true;
}

/* Pads whose rescan found no hidraw node (none, or one it cannot read: EACCES): no rescan of every /dev/hidraw* on
 * each call for them (programs ask for a pad's path per frame) until a hidraw node changes (sync_dirty_gen) or,
 * without the inotify watcher, 2 s have passed */
struct hid_miss { uint32_t key, gen; uint64_t at_ms; };
static hid_miss hid_misses[8];
static unsigned hid_miss_next;
static pthread_mutex_t hid_miss_lock = PTHREAD_MUTEX_INITIALIZER;
static bool hid_miss_fresh(uint32_t key)
{
    tt::SysvScopedLock l(hid_miss_lock);
    uint32_t gen = __atomic_load_n(&sync_dirty_gen, __ATOMIC_ACQUIRE);
    for (const hid_miss &m : hid_misses)
        if (m.key == key && m.at_ms) return m.gen == gen && (__atomic_load_n(&watcher_active, __ATOMIC_ACQUIRE) || sync_now_ms() - m.at_ms < 2000);
    return false;
}
static void hid_miss_note(uint32_t key, uint32_t gen)
{
    tt::SysvScopedLock l(hid_miss_lock);
    hid_miss *slot = &hid_misses[hid_miss_next % 8];
    for (hid_miss &m : hid_misses) if (m.key == key) slot = &m;
    if (slot == &hid_misses[hid_miss_next % 8]) hid_miss_next++;
    *slot = { key, gen, sync_now_ms() | 1 };
}
/* the hidraw device of a pad (rescanned when it is not known yet), or NULL */
static tt_hid_dev *pad_hid_raw(const tt_joy_info *j, int *out_di = nullptr)
{
    int di = hid_of_input(j->syspath, tt_hid_count());
    if (di < 0 && *j->syspath) {
        uint32_t key = fnv(j->syspath), gen = __atomic_load_n(&sync_dirty_gen, __ATOMIC_ACQUIRE);
        if (!hid_miss_fresh(key)) {
            di = hid_of_input(j->syspath, tt_hid_refresh());
            if (di < 0) hid_miss_note(key, gen);
        }
    }
    tt_hid_dev *d = di >= 0 ? tt_hid_get(di) : nullptr;
    if (d && d->ncoll > 0) {
        if (out_di) *out_di = di;
        return d;
    }
    if (out_di) *out_di = -1;
    return nullptr;
}
bool tt_joy_hid_coll(const tt_joy_info *j, int *dev, int *coll)
{
    int di = -1;
    tt_hid_dev *d = pad_hid_raw(j, &di);
    *dev = di;
    if (!d || (*coll = game_coll(d)) < 0) return false;
    return true;
}
/* the interface path of the pad's HID game collection, the one SetupDi lists (DIPROP_GUIDANDPATH, RIDI_DEVICENAME);
 * a pad without a usable hidraw game collection gets the evdev-backed HID path, preserving paired hidraw VID/PID */
void tt_joy_hid_path(const tt_joy_info *j, char *out, size_t n)
{
    Node nd{};
    nd.kind = K_HID;
    int di = -1;
    tt_hid_dev *d = pad_hid_raw(j, &di);
    int gc = d ? game_coll(d) : -1;
    if (d && gc >= 0 && hid_node_readable_now(di))
        nd.id = hid_id(d, gc, xinput_served(*j));
    else {
        uint16_t vid, pid;
        tt_hid_pad_ids(d, j->vendor, j->product, j->version, &vid, &pid, nullptr);
        nd.id = fmt("HID\\VID_%04X&PID_%04X%s\\8&%08X&0&0000", vid, pid, xinput_served(*j) ? "&IG_00" : "", pad_hid_hash(*j));
    }
    snprintf(out, n, "%s", iface_path(nd).c_str());
}
/* a pad's stable identity (DirectInput's guidInstance): its physical position, vendor and product */
uint32_t tt_joy_identity(const tt_joy_info *j)
{
    tt_hid_dev *d = pad_hid_raw(j);
    std::string pos = d ? fmt("hid:%08X", d->hash) : pad_position(*j);
    return fnv(fmt("%s/%04X/%04X", pos.c_str(), j->vendor, j->product).c_str());
}

/* ================================================================== setupapi */

namespace {
constexpr DWORD SET_MAGIC = 0x53444554;
#ifdef __x86_64__
#pragma pack(push, 8)
#else
#pragma pack(push, 1)
#endif
struct SP_DEVINFO_DATA { DWORD cbSize; GUID ClassGuid; DWORD DevInst; ULONG_PTR Reserved; };
struct SP_DEVICE_INTERFACE_DATA { DWORD cbSize; GUID InterfaceClassGuid; DWORD Flags; ULONG_PTR Reserved; };
struct SP_DEVINFO_LIST_DETAIL_DATA_A { DWORD cbSize; GUID ClassGuid; HANDLE RemoteMachineHandle; char RemoteMachineName[263]; };
struct SP_DEVINFO_LIST_DETAIL_DATA_W { DWORD cbSize; GUID ClassGuid; HANDLE RemoteMachineHandle; WCHAR RemoteMachineName[263]; };
struct SP_DEVINSTALL_PARAMS_A {
    DWORD cbSize, Flags, FlagsEx;
    HWND hwndParent;
    void *InstallMsgHandler, *InstallMsgHandlerContext;
    HANDLE FileQueue;
    ULONG_PTR ClassInstallReserved;
    DWORD Reserved;
    char DriverPath[260];
};
struct SP_DEVINSTALL_PARAMS_W {
    DWORD cbSize, Flags, FlagsEx;
    HWND hwndParent;
    void *InstallMsgHandler, *InstallMsgHandlerContext;
    HANDLE FileQueue;
    ULONG_PTR ClassInstallReserved;
    DWORD Reserved;
    WCHAR DriverPath[260];
};
struct SP_CLASSINSTALL_HEADER { DWORD cbSize; DWORD InstallFunction; };
struct FILETIME_ { DWORD dwLowDateTime, dwHighDateTime; };
struct SP_DRVINFO_DATA_V1_A { DWORD cbSize, DriverType; ULONG_PTR Reserved; char Description[256], MfgName[256], ProviderName[256]; };
struct SP_DRVINFO_DATA_V1_W { DWORD cbSize, DriverType; ULONG_PTR Reserved; WCHAR Description[256], MfgName[256], ProviderName[256]; };
struct SP_DRVINFO_DATA_V2_A { DWORD cbSize, DriverType; ULONG_PTR Reserved; char Description[256], MfgName[256], ProviderName[256]; FILETIME_ DriverDate; uint64_t DriverVersion; };
struct SP_DRVINFO_DATA_V2_W { DWORD cbSize, DriverType; ULONG_PTR Reserved; WCHAR Description[256], MfgName[256], ProviderName[256]; FILETIME_ DriverDate; uint64_t DriverVersion; };
struct SP_DRVINFO_DETAIL_DATA_A {
    DWORD cbSize;
    FILETIME_ InfDate;
    DWORD CompatIDsOffset;
    DWORD CompatIDsLength;
    ULONG_PTR Reserved;
    char SectionName[256];
    char InfFileName[260];
    char DrvDescription[256];
    char HardwareID[1];
};
struct SP_DRVINFO_DETAIL_DATA_W {
    DWORD cbSize;
    FILETIME_ InfDate;
    DWORD CompatIDsOffset;
    DWORD CompatIDsLength;
    ULONG_PTR Reserved;
    WCHAR SectionName[256];
    WCHAR InfFileName[260];
    WCHAR DrvDescription[256];
    WCHAR HardwareID[1];
};
struct SP_CLASSIMAGELIST_DATA {
    DWORD cbSize;
    HANDLE ImageList;
    ULONG_PTR Reserved;
};
struct SP_PROPCHANGE_PARAMS {
    SP_CLASSINSTALL_HEADER ClassInstallHeader;
    DWORD StateChange;
    DWORD Scope;
    DWORD HwProfile;
};
struct SP_UNREMOVEDEVICE_PARAMS {
    SP_CLASSINSTALL_HEADER ClassInstallHeader;
    DWORD Scope;
    DWORD HwProfile;
};
struct SP_MOVEDEV_PARAMS {
    SP_CLASSINSTALL_HEADER ClassInstallHeader;
    SP_DEVINFO_DATA SourceDeviceInfoData;
};
struct SP_DRVINSTALL_PARAMS {
    DWORD cbSize;
    DWORD Rank;
    DWORD Flags;
    ULONG_PTR PrivateData;
    DWORD Reserved;
};
struct SP_INSTALLWIZARD_DATA {
    SP_CLASSINSTALL_HEADER ClassInstallHeader;
    DWORD Flags;
    HANDLE DynamicPages[20];
    DWORD NumDynamicPages;
    DWORD DynamicPageFlags;
    DWORD PrivateFlags;
    LPARAM PrivateData;
    HWND hwndWizardDlg;
};
struct SP_PROPSHEETPAGE_REQUEST {
    DWORD cbSize;
    DWORD PageRequested;
    HANDLE DeviceInfoSet;
    SP_DEVINFO_DATA *DeviceInfoData;
};
#pragma pack(pop)

#ifdef __x86_64__
constexpr DWORD DETAIL_W_SIZE = 8, DETAIL_A_SIZE = 8;
static_assert(sizeof(SP_DEVINFO_DATA) == 32, "SP_DEVINFO_DATA x64");
static_assert(sizeof(SP_DEVICE_INTERFACE_DATA) == 32, "SP_DEVICE_INTERFACE_DATA x64");
static_assert(sizeof(SP_DEVINFO_LIST_DETAIL_DATA_A) == 296, "SP_DEVINFO_LIST_DETAIL_DATA_A x64");
static_assert(sizeof(SP_DEVINFO_LIST_DETAIL_DATA_W) == 560, "SP_DEVINFO_LIST_DETAIL_DATA_W x64");
static_assert(sizeof(SP_DEVINSTALL_PARAMS_A) == 320, "SP_DEVINSTALL_PARAMS_A x64");
static_assert(sizeof(SP_DEVINSTALL_PARAMS_W) == 584, "SP_DEVINSTALL_PARAMS_W x64");
static_assert(sizeof(SP_CLASSINSTALL_HEADER) == 8, "SP_CLASSINSTALL_HEADER x64");
static_assert(sizeof(SP_DRVINFO_DATA_V1_A) == 784, "SP_DRVINFO_DATA_V1_A x64");
static_assert(sizeof(SP_DRVINFO_DATA_V2_A) == 800, "SP_DRVINFO_DATA_V2_A x64");
static_assert(sizeof(SP_DRVINFO_DATA_V1_W) == 1552, "SP_DRVINFO_DATA_V1_W x64");
static_assert(sizeof(SP_DRVINFO_DATA_V2_W) == 1568, "SP_DRVINFO_DATA_V2_W x64");
static_assert(sizeof(SP_DRVINFO_DETAIL_DATA_A) == 808, "SP_DRVINFO_DETAIL_DATA_A x64");
static_assert(sizeof(SP_DRVINFO_DETAIL_DATA_W) == 1584, "SP_DRVINFO_DETAIL_DATA_W x64");
static_assert(offsetof(SP_DRVINFO_DETAIL_DATA_A, HardwareID) == 804, "SP_DRVINFO_DETAIL_DATA_A::HardwareID x64");
static_assert(offsetof(SP_DRVINFO_DETAIL_DATA_W, HardwareID) == 1576, "SP_DRVINFO_DETAIL_DATA_W::HardwareID x64");
static_assert(sizeof(SP_CLASSIMAGELIST_DATA) == 24, "SP_CLASSIMAGELIST_DATA x64");
static_assert(sizeof(SP_PROPCHANGE_PARAMS) == 20, "SP_PROPCHANGE_PARAMS x64");
static_assert(sizeof(SP_UNREMOVEDEVICE_PARAMS) == 16, "SP_UNREMOVEDEVICE_PARAMS x64");
static_assert(sizeof(SP_MOVEDEV_PARAMS) == 40, "SP_MOVEDEV_PARAMS x64");
static_assert(sizeof(SP_DRVINSTALL_PARAMS) == 32, "SP_DRVINSTALL_PARAMS x64");
static_assert(sizeof(SP_INSTALLWIZARD_DATA) == 208, "SP_INSTALLWIZARD_DATA x64");
static_assert(sizeof(SP_PROPSHEETPAGE_REQUEST) == 24, "SP_PROPSHEETPAGE_REQUEST x64");
#else
constexpr DWORD DETAIL_W_SIZE = 6, DETAIL_A_SIZE = 5;   /* setupapi.h packs to 1 byte on Win32 */
static_assert(sizeof(SP_DEVINFO_DATA) == 28, "SP_DEVINFO_DATA i386");
static_assert(sizeof(SP_DEVICE_INTERFACE_DATA) == 28, "SP_DEVICE_INTERFACE_DATA i386");
static_assert(sizeof(SP_DEVINFO_LIST_DETAIL_DATA_A) == 287, "SP_DEVINFO_LIST_DETAIL_DATA_A i386");
static_assert(sizeof(SP_DEVINFO_LIST_DETAIL_DATA_W) == 550, "SP_DEVINFO_LIST_DETAIL_DATA_W i386");
static_assert(sizeof(SP_DEVINSTALL_PARAMS_A) == 296, "SP_DEVINSTALL_PARAMS_A i386");
static_assert(sizeof(SP_DEVINSTALL_PARAMS_W) == 556, "SP_DEVINSTALL_PARAMS_W i386");
static_assert(sizeof(SP_CLASSINSTALL_HEADER) == 8, "SP_CLASSINSTALL_HEADER i386");
static_assert(sizeof(SP_DRVINFO_DATA_V1_A) == 780, "SP_DRVINFO_DATA_V1_A i386");
static_assert(sizeof(SP_DRVINFO_DATA_V2_A) == 796, "SP_DRVINFO_DATA_V2_A i386");
static_assert(sizeof(SP_DRVINFO_DATA_V1_W) == 1548, "SP_DRVINFO_DATA_V1_W i386");
static_assert(sizeof(SP_DRVINFO_DATA_V2_W) == 1564, "SP_DRVINFO_DATA_V2_W i386");
static_assert(sizeof(SP_DRVINFO_DETAIL_DATA_A) == 797, "SP_DRVINFO_DETAIL_DATA_A i386");
static_assert(sizeof(SP_DRVINFO_DETAIL_DATA_W) == 1570, "SP_DRVINFO_DETAIL_DATA_W i386");
static_assert(offsetof(SP_DRVINFO_DETAIL_DATA_A, HardwareID) == 796, "SP_DRVINFO_DETAIL_DATA_A::HardwareID i386");
static_assert(offsetof(SP_DRVINFO_DETAIL_DATA_W, HardwareID) == 1568, "SP_DRVINFO_DETAIL_DATA_W::HardwareID i386");
static_assert(sizeof(SP_CLASSIMAGELIST_DATA) == 12, "SP_CLASSIMAGELIST_DATA i386");
static_assert(sizeof(SP_PROPCHANGE_PARAMS) == 20, "SP_PROPCHANGE_PARAMS i386");
static_assert(sizeof(SP_UNREMOVEDEVICE_PARAMS) == 16, "SP_UNREMOVEDEVICE_PARAMS i386");
static_assert(sizeof(SP_MOVEDEV_PARAMS) == 36, "SP_MOVEDEV_PARAMS i386");
static_assert(sizeof(SP_DRVINSTALL_PARAMS) == 20, "SP_DRVINSTALL_PARAMS i386");
static_assert(sizeof(SP_INSTALLWIZARD_DATA) == 112, "SP_INSTALLWIZARD_DATA i386");
static_assert(sizeof(SP_PROPSHEETPAGE_REQUEST) == 16, "SP_PROPSHEETPAGE_REQUEST i386");
#endif
enum { DIGCF_PRESENT = 2, DIGCF_ALLCLASSES = 4, DIGCF_DEVICEINTERFACE = 0x10 };
enum { SPDIT_NODRIVER = 0, SPDIT_CLASSDRIVER = 1, SPDIT_COMPATDRIVER = 2 };

struct InstallParams {
    DWORD Flags = 0, FlagsEx = 0;
    HWND hwndParent = NULL;
    void *InstallMsgHandler = NULL, *InstallMsgHandlerContext = NULL;
    HANDLE FileQueue = NULL;
    ULONG_PTR ClassInstallReserved = 0;
    DWORD Reserved = 0;
    bool msg_handler_ansi = false;
    std::string DriverPath;
};
struct DriverEntry {
    DWORD type = 0;
    std::string desc, mfg, provider, section, inf_file;
    std::vector<std::string> hwids, compat;
    FILETIME_ date{ 0, 0 };
    uint64_t version = 0;
    DWORD rank = 0;
    DWORD flags = 0;
    ULONG_PTR priv_data = 0;
};
struct DriverState {
    std::vector<DriverEntry> class_drvs;
    std::vector<DriverEntry> compat_drvs;
    DWORD sel_type = SPDIT_NODRIVER;
    size_t sel_idx = 0;
};
struct DevSet {
    DWORD magic;
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    int refs = 1;            /* 1 for membership in `sets_head`, +1 per active SetRef */
    DevSet *next = nullptr;
    GUID cls{};
    bool has_cls = false;
    bool has_ifaces = false;
    int selected_node = -1;
    bool cancel_driver_search = false;
    std::vector<int> nodes;
    std::vector<ULONG_PTR> set_ifaces;
    std::vector<ULONG_PTR> deleted_ifaces;
    std::vector<ULONG_PTR> removed_ifaces;
    InstallParams set_params;
    std::map<int, InstallParams> dev_params;
    std::vector<uint8_t> set_cls_params;
    std::map<int, std::vector<uint8_t>> dev_cls_params;
    DriverState set_drivers;
    std::map<int, DriverState> dev_drivers;
};

/* pending PnP installation tracking for CMP_WaitNoPendingInstallEvents */
pthread_mutex_t install_lock = PTHREAD_MUTEX_INITIALIZER;
pthread_cond_t install_cond = PTHREAD_COND_INITIALIZER;
int pending_installs = 0;
struct PendingInstallGuard {
    PendingInstallGuard()
    {
        tt::SysvScopedLock l(install_lock);
        __atomic_add_fetch(&pending_installs, 1, __ATOMIC_RELEASE);
    }
    ~PendingInstallGuard()
    {
        tt::SysvScopedLock l(install_lock);
        if (__atomic_sub_fetch(&pending_installs, 1, __ATOMIC_ACQ_REL) == 0)
            pthread_cond_broadcast(&install_cond);
    }
};

/* live class image lists (SetupDiGetClassImageList / DestroyClassImageList / GetClassImageIndex) */
constexpr DWORD CIL_MAGIC = 0x43494C54;
struct ClassImageList {
    DWORD magic;
    HANDLE himl;
    std::vector<GUID> guids;
};
pthread_mutex_t cil_lock = PTHREAD_MUTEX_INITIALIZER;
std::vector<ClassImageList *> class_imagelists;

/* live sets: a handle is checked against them, never dereferenced blindly.
 * Lock order: s->lock (Level 1) -> sets_lock (Level 2) -> nodes_lock (Level 3). */
pthread_mutex_t sets_lock = PTHREAD_MUTEX_INITIALIZER;
DevSet *sets_head = nullptr;
void retire_unregistered_custom_node(int ni)
{
    std::string reg_path;
    {
        tt::SysvScopedLock l(nodes_lock);
        if (ni < 0 || (size_t)ni >= nodes.size()) return;
        if (nodes[ni].kind != K_CUSTOM || nodes[ni].registered) return;
        reg_path = "SYSTEM\\CurrentControlSet\\Enum\\" + nodes[ni].id;
        nodes[ni].present = false;
        nodes[ni].removed = true;
        dev_custom_props.erase(ni);
        iface_custom_props.erase((ULONG_PTR)ni + 1);
        for (size_t ci = 0; ci < custom_ifaces.size(); ci++) {
            if (custom_ifaces[ci].ni == ni) {
                custom_ifaces[ci].active = false;
                iface_custom_props.erase(CUSTOM_IFACE_TAG | ((ULONG_PTR)ci + 1));
            }
        }
    }
    if (!reg_path.empty()) {
        reg_delete_tree(HKEY_LOCAL_MACHINE_, reg_path);
        reg_prune_empty_enum_parents(reg_path);
    }
}
void prune_deleted_custom_nodes()
{
    std::vector<std::pair<int, std::string>> check;
    {
        tt::SysvScopedLock l(nodes_lock);
        for (size_t i = 1; i < nodes.size(); i++) {
            if (nodes[i].kind == K_CUSTOM && nodes[i].registered && !nodes[i].removed) {
                if (!tt::try_vec_grow(check, check.size() + 1u) || !tt::try_alloc_probe(nodes[i].id.size() + 1u)) break;
                check.push_back({ (int)i, nodes[i].id });
            }
        }
    }
    std::vector<int> dead;
    for (auto &kv : check) {
        HANDLE k = NULL;
        if (reg_open_or_create(HKEY_LOCAL_MACHINE_, "SYSTEM\\CurrentControlSet\\Enum\\" + kv.second, 0x20019 /* KEY_READ */, true, &k) == 0) {
            ((reg_close_t)DEVENUM_CACHED_BUILTIN("advapi32", "RegCloseKey"))(k);
        } else {
            dead.push_back(kv.first);
        }
    }
    if (!dead.empty()) {
        tt::SysvScopedLock l(nodes_lock);
        for (int ni : dead) {
            if (ni >= 0 && (size_t)ni < nodes.size() && nodes[ni].kind == K_CUSTOM && nodes[ni].registered) {
                nodes[ni].registered = false;
                nodes[ni].present = false;
                nodes[ni].removed = true;
            }
        }
    }
}
void destroy_devset(DevSet *s)
{
    {
        tt::SysvScopedLock l(nodes_lock);
        for (int ni : s->nodes)
            if (ni >= 0 && (size_t)ni < nodes.size() && nodes[ni].live_set_refs > 0) nodes[ni].live_set_refs--;
    }
    for (int ni : s->nodes) retire_unregistered_custom_node(ni);
    tt::kill_magic(s->magic);
    pthread_mutex_destroy(&s->lock);
    delete s;
}
DevSet *new_set(const GUID *cls)
{
    DevSet *s = new (std::nothrow) DevSet{};
    if (!s) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    s->magic = SET_MAGIC;
    s->has_cls = cls != NULL;
    if (cls) memcpy(&s->cls, cls, sizeof(GUID));
    tt::SysvScopedLock l(sets_lock);
    s->next = sets_head;
    sets_head = s;
    return s;
}
struct SetRef {
    DevSet *s = nullptr;
    SetRef() = default;
    explicit SetRef(HANDLE h)
    {
        {
            tt::SysvScopedLock l(sets_lock);
            for (DevSet *p = sets_head; p; p = p->next) if ((HANDLE)p == h) { s = p; s->refs++; break; }
        }
        if (!s) { tt_set_last_error(ERROR_INVALID_HANDLE); return; }
        pthread_mutex_lock(&s->lock);
    }
    static SetRef create(const GUID *cls)
    {
        SetRef r;
        DevSet *p = new (std::nothrow) DevSet{};
        if (!p) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return r; }
        p->magic = SET_MAGIC;
        p->refs = 2;   /* 1 for `sets_head`, 1 for this SetRef */
        p->has_cls = cls != NULL;
        if (cls) memcpy(&p->cls, cls, sizeof(GUID));
        pthread_mutex_lock(&p->lock);
        { tt::SysvScopedLock l(sets_lock); p->next = sets_head; sets_head = p; }
        r.s = p;
        return r;
    }
    SetRef(const SetRef &) = delete;
    SetRef &operator=(const SetRef &) = delete;
    SetRef(SetRef &&o) noexcept : s(o.s) { o.s = nullptr; }
    SetRef &operator=(SetRef &&o) noexcept { if (this != &o) { reset(); s = o.s; o.s = nullptr; } return *this; }
    void reset()
    {
        if (!s) return;
        DevSet *p = s;
        s = nullptr;
        pthread_mutex_unlock(&p->lock);
        bool dead = false;
        { tt::SysvScopedLock l(sets_lock); dead = (--p->refs == 0); }
        if (dead) destroy_devset(p);
    }
    ~SetRef() { reset(); }
    DevSet *get() const { return s; }
    DevSet *operator->() const { return s; }
    explicit operator bool() const { return s != nullptr; }
};
void add_to_set(DevSet *s, int ni)
{
    if (std::find(s->nodes.begin(), s->nodes.end(), ni) == s->nodes.end()) {
        if (!tt::try_vec_grow(s->nodes, s->nodes.size() + 1u)) return;
        s->nodes.push_back(ni);
        tt::SysvScopedLock l(nodes_lock);
        if (ni >= 0 && (size_t)ni < nodes.size()) nodes[ni].live_set_refs++;
    }
}
void fill_devinfo(SP_DEVINFO_DATA *d, int ni)
{
    Info i; node_info(node_copy(ni), i);
    SP_DEVINFO_DATA out{};
    out.cbSize = sizeof out; out.ClassGuid = i.cls; out.DevInst = devinst_of(ni); out.Reserved = (ULONG_PTR)ni + 1;
    memcpy(d, &out, sizeof out);
}
/* the node an SP_DEVINFO_DATA names inside a set; sets the error */
int devinfo_node(const DevSet *s, const SP_DEVINFO_DATA *d)
{
    if (!d) { tt_set_last_error(ERROR_INVALID_PARAMETER); return -1; }
    SP_DEVINFO_DATA copy;
    if (!tt_peek_copy(&copy, d, sizeof copy)) { tt_set_last_error(ERROR_INVALID_USER_BUFFER); return -1; }
    if (copy.cbSize != sizeof copy || copy.Reserved == 0 || copy.Reserved > (ULONG_PTR)INT_MAX) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return -1;
    }
    int ni = (int)(copy.Reserved - 1);
    if (std::find(s->nodes.begin(), s->nodes.end(), ni) == s->nodes.end()) { tt_set_last_error(ERROR_INVALID_PARAMETER); return -1; }
    return ni;
}
bool iface_lookup(const DevSet *s, const SP_DEVICE_INTERFACE_DATA *d, IfaceRef &out)
{
    if (!d) { tt_set_last_error(ERROR_INVALID_PARAMETER); return false; }
    SP_DEVICE_INTERFACE_DATA copy;
    if (!tt_peek_copy(&copy, d, sizeof copy)) { tt_set_last_error(ERROR_INVALID_USER_BUFFER); return false; }
    if (copy.cbSize != sizeof copy) { tt_set_last_error(ERROR_INVALID_PARAMETER); return false; }
    if (std::find(s->deleted_ifaces.begin(), s->deleted_ifaces.end(), copy.Reserved) != s->deleted_ifaces.end()) {
        tt_set_last_error(ERROR_NO_SUCH_DEVICE_INTERFACE);
        return false;
    }
    if (!resolve_iface_token(copy.Reserved, out)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return false; }
    if (std::find(s->nodes.begin(), s->nodes.end(), out.ni) == s->nodes.end()) { tt_set_last_error(ERROR_INVALID_PARAMETER); return false; }
    return true;
}
bool enum_match(const Node &n, const std::string &e)
{
    if (e.empty()) return true;
    if (!strcasecmp(n.id.c_str(), e.c_str())) return true;
    return n.id.size() > e.size() && !strncasecmp(n.id.c_str(), e.c_str(), e.size()) && n.id[e.size()] == '\\';
}
std::string iface_parent_key_path(const IfaceRef &ir)
{
    Node n = node_copy(ir.ni);
    std::string ip = iface_path_for(n, ir.cls);
    std::string cls = guid_str(ir.cls);
    return "SYSTEM\\CurrentControlSet\\Control\\DeviceClasses\\" + cls + "\\##?#" + ip.substr(4);
}
std::string iface_reg_key_path(const IfaceRef &ir)
{
    return iface_parent_key_path(ir) + "\\#" + ir.ref + "\\Device Parameters";
}
std::string dev_key_subpath(int ni, DWORD keytype)
{
    if (keytype == 1) return "SYSTEM\\CurrentControlSet\\Enum\\" + node_copy(ni).id + "\\Device Parameters";
    Info i; node_info(node_copy(ni), i);
    return "SYSTEM\\CurrentControlSet\\Control\\Class\\" + guid_str(i.cls) + fmt("\\%04d", class_ordinal(ni));
}
void install_inf_reg_section(HANDLE inf, const WCHAR *sect, HANDLE key)
{
    if (!inf || inf == INVALID_HANDLE_VALUE || !sect || !key || key == INVALID_HANDLE_VALUE) return;
    std::u16string wsec;
    if (!tt_peek_guest_wstr(sect, wsec, false) || wsec.empty()) return;
    typedef BOOL (WINAPI *ifis_t)(HWND, HANDLE, const WCHAR *, UINT, HANDLE, const WCHAR *, UINT, void *, void *, HANDLE, void *);
    if (auto fn = (ifis_t)DEVENUM_CACHED_BUILTIN("setupapi", "SetupInstallFromInfSectionW"))
        fn(NULL, inf, (const WCHAR *)wsec.c_str(), 4 /* SPINST_REGISTRY */, key, NULL, 0, NULL, NULL, NULL, NULL);
}
HANDLE get_class_devs(const GUID *g, const std::string &enumerator, bool has_enum, HANDLE existing, DWORD flags, const std::string &machine)
{
    if (!is_local_machine(machine)) { tt_set_last_error(ERROR_INVALID_MACHINENAME); return INVALID_HANDLE_VALUE; }
    if (!g && !(flags & DIGCF_ALLCLASSES)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return INVALID_HANDLE_VALUE; }
    if ((flags & 1u /* DIGCF_DEFAULT */) && !(flags & DIGCF_DEVICEINTERFACE)) { tt_set_last_error(ERROR_INVALID_FLAGS); return INVALID_HANDLE_VALUE; }
    /* unknown bits are ignored; every bit set and no class: no default interface (Windows 11: run18 sweep261) */
    if (!g && (flags & 0x1Fu) == 0x1Fu) { tt_set_last_error(0xE000021Au /* ERROR_NO_DEFAULT_DEVICE_INTERFACE */); return INVALID_HANDLE_VALUE; }
    if (g && !tt_mem_readable(g, sizeof(GUID))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return INVALID_HANDLE_VALUE; }
    if (has_enum) {
        if (flags & DIGCF_DEVICEINTERFACE) {
            if (!valid_devinst_id(enumerator)) {
                tt_set_last_error(ERROR_INVALID_DATA);
                return INVALID_HANDLE_VALUE;
            }
        } else {
            if (enumerator.empty() || enumerator.back() == '\\' || enumerator.front() == '\\') {
                tt_set_last_error(ERROR_INVALID_DATA);
                return INVALID_HANDLE_VALUE;
            }
            size_t s1 = enumerator.find('\\');
            if (s1 != std::string::npos && enumerator.find('\\', s1 + 1) != std::string::npos) {
                tt_set_last_error(ERROR_INVALID_DATA);
                return INVALID_HANDLE_VALUE;
            }
        }
    }
    GUID gg{};
    if (g) gg = load_guid(g);
    SetRef ref;
    if (existing && existing != INVALID_HANDLE_VALUE) {
        ref = SetRef(existing);
        if (!ref) return INVALID_HANDLE_VALUE;
    } else {
        ref = SetRef::create(g && !(flags & (DIGCF_ALLCLASSES | DIGCF_DEVICEINTERFACE)) ? &gg : NULL);
        if (!ref) return INVALID_HANDLE_VALUE;
    }
    if (flags & DIGCF_DEVICEINTERFACE) ref->has_ifaces = true;
    if (!(flags & DIGCF_ALLCLASSES))
        want_iface_class(g ? &gg : nullptr);
    sync_nodes();
    prune_deleted_custom_nodes();
    int n = node_count();
    struct MatchedNode { std::string uid; int ni; bool live; };
    std::vector<MatchedNode> matched;
    bool any_live = false;
    for (int i = 1; i < n; i++) {
        Node nd = node_copy(i);
        if (!nd.registered || nd.removed) continue;
        if ((flags & DIGCF_PRESENT) && !nd.present) continue;
        if (has_enum && !enum_match(nd, enumerator)) continue;
        if (flags & DIGCF_DEVICEINTERFACE) {
            bool match = false;
            const GUID *ic = iface_class(nd);
            if (ic && ((flags & DIGCF_ALLCLASSES) || tt_guid_eq(gg, *ic))) match = true;
            if (!match) {
                tt::SysvScopedLock l(nodes_lock);
                for (const auto &ci : custom_ifaces)
                    if (ci.ni == i && !ci.removed && ((flags & DIGCF_ALLCLASSES) || tt_guid_eq(gg, ci.cls))) { match = true; break; }
            }
            if (!match) continue;
        } else if (!(flags & DIGCF_ALLCLASSES)) {
            Info inf; node_info(nd, inf);
            if (!tt_guid_eq(inf.cls, gg)) continue;
        }
        std::string uid = nd.id;
        for (char &ch : uid) if ((unsigned char)ch < 128) ch = (char)toupper((unsigned char)ch);
        if (nd.live_set_refs > 0) any_live = true;
        matched.push_back({ std::move(uid), i, nd.live_set_refs > 0 });
    }
    /* Live devnodes held in an open HDEVINFO keep creation order; registry-only devices enumerate alphabetically. */
    if (!any_live)
        std::sort(matched.begin(), matched.end(), [](const MatchedNode &a, const MatchedNode &b) { return a.uid < b.uid; });
    for (const auto &m : matched) {
        int i = m.ni;
        add_to_set(ref.get(), i);
        if (flags & DIGCF_DEVICEINTERFACE) {
            Node nd = node_copy(i);
            const GUID *ic = iface_class(nd);
            if (ic && ((flags & DIGCF_ALLCLASSES) || tt_guid_eq(gg, *ic))) {
                ULONG_PTR tok = (ULONG_PTR)i + 1;
                if (std::find(ref->set_ifaces.begin(), ref->set_ifaces.end(), tok) == ref->set_ifaces.end() &&
                    tt::try_vec_grow(ref->set_ifaces, ref->set_ifaces.size() + 1u))
                    ref->set_ifaces.push_back(tok);
            }
            tt::SysvScopedLock l(nodes_lock);
            for (size_t ci = 0; ci < custom_ifaces.size(); ci++) {
                const auto &c = custom_ifaces[ci];
                if (c.ni == i && !c.removed && ((flags & DIGCF_ALLCLASSES) || tt_guid_eq(gg, c.cls))) {
                    ULONG_PTR tok = CUSTOM_IFACE_TAG | ((ULONG_PTR)ci + 1);
                    if (std::find(ref->set_ifaces.begin(), ref->set_ifaces.end(), tok) == ref->set_ifaces.end()) {
                        if (!tt::try_vec_grow(ref->set_ifaces, ref->set_ifaces.size() + 1u)) break;
                        ref->set_ifaces.push_back(tok);
                    }
                }
            }
        }
    }
    tt_set_last_error(0);
    return (HANDLE)ref.get();
}
}   /* namespace */

static bool safe_probe_wstr(const WCHAR *p, std::string &out);
static bool safe_probe_astr(const char *p, std::string &out);
static bool safe_probe_opt_wstr(const WCHAR *p, std::string &out) { if (!p) { out.clear(); return true; } return safe_probe_wstr(p, out); }
static bool safe_probe_opt_astr(const char *p, std::string &out) { if (!p) { out.clear(); return true; } return safe_probe_astr(p, out); }

static WINAPI HANDLE tt_SetupDiGetClassDevsExW(const GUID *g, const WCHAR *e, HWND p, DWORD f, HANDLE set, const WCHAR *m, void *r)
{
    (void)p;
    if (r) { tt_set_last_error(ERROR_INVALID_PARAMETER); return INVALID_HANDLE_VALUE; }
    if (g && !tt_mem_readable(g, sizeof(GUID))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return INVALID_HANDLE_VALUE; }
    std::string es, ms;
    if (!safe_probe_opt_wstr(e, es) || !safe_probe_opt_wstr(m, ms)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return INVALID_HANDLE_VALUE; }
    return get_class_devs(g, es, e != nullptr, set, f, ms);
}
static WINAPI HANDLE tt_SetupDiGetClassDevsExA(const GUID *g, const char *e, HWND p, DWORD f, HANDLE set, const char *m, void *r)
{
    (void)p;
    if (r) { tt_set_last_error(ERROR_INVALID_PARAMETER); return INVALID_HANDLE_VALUE; }
    if (g && !tt_mem_readable(g, sizeof(GUID))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return INVALID_HANDLE_VALUE; }
    std::string es, ms;
    if (!safe_probe_opt_astr(e, es) || !safe_probe_opt_astr(m, ms)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return INVALID_HANDLE_VALUE; }
    return get_class_devs(g, es, e != nullptr, set, f, ms);
}
static WINAPI HANDLE tt_SetupDiGetClassDevsW(const GUID *g, const WCHAR *e, HWND p, DWORD f) { return tt_SetupDiGetClassDevsExW(g, e, p, f, NULL, NULL, NULL); }
static WINAPI HANDLE tt_SetupDiGetClassDevsA(const GUID *g, const char *e, HWND p, DWORD f) { return tt_SetupDiGetClassDevsExA(g, e, p, f, NULL, NULL, NULL); }
static WINAPI HANDLE tt_SetupDiCreateDeviceInfoListExW(const GUID *g, HWND p, const WCHAR *m, void *r)
{
    (void)p;
    if (r) { tt_set_last_error(ERROR_INVALID_PARAMETER); return INVALID_HANDLE_VALUE; }
    if (g && !tt_mem_readable(g, sizeof(GUID))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return INVALID_HANDLE_VALUE; }
    std::string ms;
    if (!safe_probe_opt_wstr(m, ms)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return INVALID_HANDLE_VALUE; }
    if (!is_local_machine(ms)) { tt_set_last_error(ERROR_INVALID_MACHINENAME); return INVALID_HANDLE_VALUE; }
    DevSet *ds = new_set(g);
    if (!ds) return INVALID_HANDLE_VALUE;
    tt_set_last_error(0);
    return (HANDLE)ds;
}
static WINAPI HANDLE tt_SetupDiCreateDeviceInfoListExA(const GUID *g, HWND p, const char *m, void *r)
{
    (void)p;
    if (r) { tt_set_last_error(ERROR_INVALID_PARAMETER); return INVALID_HANDLE_VALUE; }
    if (g && !tt_mem_readable(g, sizeof(GUID))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return INVALID_HANDLE_VALUE; }
    std::string ms;
    if (!safe_probe_opt_astr(m, ms)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return INVALID_HANDLE_VALUE; }
    if (!is_local_machine(ms)) { tt_set_last_error(ERROR_INVALID_MACHINENAME); return INVALID_HANDLE_VALUE; }
    DevSet *ds = new_set(g);
    if (!ds) return INVALID_HANDLE_VALUE;
    tt_set_last_error(0);
    return (HANDLE)ds;
}
static WINAPI HANDLE tt_SetupDiCreateDeviceInfoList(const GUID *g, HWND p) { return tt_SetupDiCreateDeviceInfoListExW(g, p, NULL, NULL); }
static void invoke_destroy_private_data(HANDLE h, bool has_cls, const GUID &cls);
static bool unlink_and_destroy_devset(HANDLE h)
{
    DevSet *s = nullptr;
    bool dead = false;
    {
        tt::SysvScopedLock l(sets_lock);
        DevSet **pp = &sets_head;
        while (*pp && (HANDLE)*pp != h) pp = &(*pp)->next;
        if (!*pp) return false;
        s = *pp;
        *pp = s->next;
        s->next = nullptr;
        dead = (--s->refs == 0);
    }
    if (dead) destroy_devset(s);
    return true;
}
static WINAPI BOOL tt_SetupDiDestroyDeviceInfoList(HANDLE h)
{
    bool has_cls = false;
    GUID cls{};
    {
        tt::SysvScopedLock l(sets_lock);
        DevSet *found = nullptr;
        for (DevSet *p = sets_head; p; p = p->next) if ((HANDLE)p == h) { found = p; break; }
        if (!found) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
        has_cls = found->has_cls;
        cls = found->cls;
    }
    if (has_cls) {
        tt::UnwindUndo ds_undo(h, [](void *p) { if (p) unlink_and_destroy_devset((HANDLE)p); });
        invoke_destroy_private_data(h, has_cls, cls);
        ds_undo.end();
    }
    if (!unlink_and_destroy_devset(h)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    tt_set_last_error(0);
    return TRUE;
}
static WINAPI BOOL tt_SetupDiGetDeviceInfoListClass(HANDLE h, GUID *cls)
{
    if (cls && !tt_mem_writable(cls, sizeof(GUID))) { tt_set_last_error(ERROR_INVALID_USER_BUFFER); return FALSE; }
    bool has_cls = false;
    GUID g{};
    {
        SetRef ref(h);
        if (!ref) return FALSE;
        if (!cls) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        has_cls = ref->has_cls;
        g = ref->cls;
    }
    if (!has_cls) { tt_set_last_error(ERROR_NO_ASSOCIATED_CLASS); return FALSE; }
    store_guid(cls, g);
    return TRUE;
}
static WINAPI BOOL tt_SetupDiGetDeviceInfoListDetailW(HANDLE h, SP_DEVINFO_LIST_DETAIL_DATA_W *d)
{
    if (!d || !tt_mem_writable(d, sizeof *d)) {
        SetRef ref(h);
        if (!ref) return FALSE;
        tt_set_last_error(ERROR_INVALID_USER_BUFFER);
        return FALSE;
    }
    DWORD cb = 0; memcpy(&cb, d, 4);
    bool has_cls = false;
    GUID g{};
    {
        SetRef ref(h);
        if (!ref) return FALSE;
        if (cb != sizeof *d) { tt_set_last_error(ERROR_INVALID_USER_BUFFER); return FALSE; }
        has_cls = ref->has_cls;
        g = ref->cls;
    }
    SP_DEVINFO_LIST_DETAIL_DATA_W out{};
    out.cbSize = sizeof out;
    if (has_cls) out.ClassGuid = g;
    memcpy(d, &out, sizeof out);
    return TRUE;
}
static WINAPI BOOL tt_SetupDiGetDeviceInfoListDetailA(HANDLE h, SP_DEVINFO_LIST_DETAIL_DATA_A *d)
{
    if (!d || !tt_mem_writable(d, sizeof *d)) {
        SetRef ref(h);
        if (!ref) return FALSE;
        tt_set_last_error(ERROR_INVALID_USER_BUFFER);
        return FALSE;
    }
    DWORD cb = 0; memcpy(&cb, d, 4);
    bool has_cls = false;
    GUID g{};
    {
        SetRef ref(h);
        if (!ref) return FALSE;
        if (cb != sizeof *d) { tt_set_last_error(ERROR_INVALID_USER_BUFFER); return FALSE; }
        has_cls = ref->has_cls;
        g = ref->cls;
    }
    SP_DEVINFO_LIST_DETAIL_DATA_A out{};
    out.cbSize = sizeof out;
    if (has_cls) out.ClassGuid = g;
    memcpy(d, &out, sizeof out);
    return TRUE;
}
static BOOL create_devinfo(HANDLE h, const std::string &name, const GUID *cls, const std::string &desc, DWORD flags, SP_DEVINFO_DATA *out)
{
    if (flags & ~3u /* DICD_GENERATE_ID | DICD_INHERIT_CLASSDRVS */) { tt_set_last_error(ERROR_INVALID_FLAGS); return FALSE; }
    SetRef ref(h);
    if (!ref) return FALSE;
    if (name.empty() || !cls || !tt_mem_readable(cls, sizeof(GUID))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    GUID c = load_guid(cls);
    if (ref->has_cls && !tt_guid_eq(ref->cls, c)) { tt_set_last_error(ERROR_CLASS_MISMATCH); return FALSE; }
    if (flags & 1 /* DICD_GENERATE_ID */) {
        if (!valid_gen_id_name(name)) { tt_set_last_error(ERROR_INVALID_DEVINST_NAME); return FALSE; }
    } else {
        if (!valid_devinst_id(name)) { tt_set_last_error(ERROR_INVALID_DEVINST_NAME); return FALSE; }
    }
    sync_nodes();
    prune_deleted_custom_nodes();
    int ni = -1;
    {
        tt::SysvScopedLock l(nodes_lock);
        if (nodes.empty()) {
            if (!tt::try_vec_grow(nodes, 1u)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
            nodes.push_back({ "HTREE\\ROOT\\0", -1, K_ROOT, -1, -1, true, true, nullptr, nullptr, nullptr });
        }
        std::string uname = name;
        for (char &ch : uname) if ((unsigned char)ch < 128) ch = (char)toupper((unsigned char)ch);
        std::string id;
        if (flags & 1 /* DICD_GENERATE_ID */) {
            for (int idx = 0; idx < 10000; idx++) {
                std::string cand = fmt("ROOT\\%s\\%04d", uname.c_str(), idx);
                if (find_id_locked(cand.c_str()) < 0) { id = cand; break; }
            }
            if (id.empty()) { tt_set_last_error(ERROR_DEVINST_ALREADY_EXISTS); return FALSE; }
        } else {
            if (find_id_locked(uname.c_str()) >= 0) { tt_set_last_error(ERROR_DEVINST_ALREADY_EXISTS); return FALSE; }
            HANDLE ek = NULL;
            if (reg_open_or_create(HKEY_LOCAL_MACHINE_, "SYSTEM\\CurrentControlSet\\Enum\\" + uname, 0x20019 /* KEY_READ */, true, &ek) == 0) {
                ((reg_close_t)DEVENUM_CACHED_BUILTIN("advapi32", "RegCloseKey"))(ek);
                tt_set_last_error(ERROR_DEVINST_ALREADY_EXISTS);
                return FALSE;
            }
            id = uname;
        }
        if (!tt::try_vec_grow(nodes, nodes.size() + 1u)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        Node nd{ id, 0, K_CUSTOM, -1, -1, true, true, nullptr, nullptr, nullptr, c, desc, false };
        nodes.push_back(std::move(nd));
        ni = (int)nodes.size() - 1;
    }
    {
        std::string reg_path = "SYSTEM\\CurrentControlSet\\Enum\\" + node_copy(ni).id;
        HANDLE ek = NULL;
        if (reg_open_or_create(HKEY_LOCAL_MACHINE_, reg_path, 0x20006 /* KEY_WRITE */, false, &ek) == 0) {
            ((reg_close_t)DEVENUM_CACHED_BUILTIN("advapi32", "RegCloseKey"))(ek);
            DWORD phantom = 1;
            reg_write_val(HKEY_LOCAL_MACHINE_, reg_path, "Phantom", 4 /* REG_DWORD */, (const BYTE *)&phantom, 4);
            std::string cls_s = guid_str(c);
            for (char &ch : cls_s) if ((unsigned char)ch < 128) ch = (char)tolower((unsigned char)ch);
            tt::U16 wcls(cls_s.c_str());
            if (wcls.c_str())
                reg_write_val(HKEY_LOCAL_MACHINE_, reg_path, "ClassGUID", 1 /* REG_SZ */, (const BYTE *)wcls.c_str(), (DWORD)((tt_wcslen(wcls) + 1) * sizeof(WCHAR)));
            if (!desc.empty()) {
                tt::U16 wdesc(desc.c_str());
                if (wdesc.c_str())
                    reg_write_val(HKEY_LOCAL_MACHINE_, reg_path, "DeviceDesc", 1 /* REG_SZ */, (const BYTE *)wdesc.c_str(), (DWORD)((tt_wcslen(wdesc) + 1) * sizeof(WCHAR)));
            }
        }
    }
    add_to_set(ref.get(), ni);
    if (out) {
        /* Windows creates and adds the device before checking out->cbSize (setupapi:devinst parity) */
        if (!tt_mem_writable(out, sizeof *out)) { tt_set_last_error(ERROR_INVALID_USER_BUFFER); return FALSE; }
        DWORD cb = 0; memcpy(&cb, out, 4);
        if (cb != sizeof *out) { tt_set_last_error(ERROR_INVALID_USER_BUFFER); return FALSE; }
        fill_devinfo(out, ni);
    }
    return TRUE;
}
static WINAPI BOOL tt_SetupDiCreateDeviceInfoW(HANDLE h, const WCHAR *n, const GUID *c, const WCHAR *d, HWND p, DWORD f, SP_DEVINFO_DATA *o)
{
    (void)p;
    if (f & ~3u) { tt_set_last_error(ERROR_INVALID_FLAGS); return FALSE; }
    std::string ns, ds;
    if (!safe_probe_opt_wstr(n, ns) || !safe_probe_opt_wstr(d, ds)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return create_devinfo(h, ns, c, ds, f, o);
}
static WINAPI BOOL tt_SetupDiCreateDeviceInfoA(HANDLE h, const char *n, const GUID *c, const char *d, HWND p, DWORD f, SP_DEVINFO_DATA *o)
{
    (void)p;
    if (!n) { tt_set_last_error(ERROR_INVALID_DEVINST_NAME); return FALSE; }
    std::string ns, ds;
    if (!safe_probe_opt_astr(n, ns) || !safe_probe_opt_astr(d, ds)) { tt_set_last_error(ERROR_INVALID_DEVINST_NAME); return FALSE; }
    return create_devinfo(h, ns, c, ds, f, o);
}
static WINAPI BOOL tt_SetupDiDeleteDeviceInfo(HANDLE h, SP_DEVINFO_DATA *dev)
{
    SetRef ref(h);
    if (!ref) return FALSE;
    int ni = devinfo_node(ref.get(), dev);
    if (ni < 0) return FALSE;
    auto old_sz = ref->nodes.size();
    ref->nodes.erase(std::remove(ref->nodes.begin(), ref->nodes.end(), ni), ref->nodes.end());
    if (ref->nodes.size() < old_sz) {
        tt::SysvScopedLock l(nodes_lock);
        if (ni >= 0 && (size_t)ni < nodes.size() && nodes[ni].live_set_refs > 0) nodes[ni].live_set_refs--;
    }
    if (ref->selected_node == ni) ref->selected_node = -1;
    ref->dev_params.erase(ni);
    ref->dev_cls_params.erase(ni);
    ref->dev_drivers.erase(ni);
    retire_unregistered_custom_node(ni);
    return TRUE;
}
static WINAPI BOOL tt_SetupDiSetSelectedDevice(HANDLE h, SP_DEVINFO_DATA *dev)
{
    SetRef ref(h);
    if (!ref) return FALSE;
    if (!dev) { ref->selected_node = -1; return TRUE; }
    int ni = devinfo_node(ref.get(), dev);
    if (ni < 0) return FALSE;
    ref->selected_node = ni;
    return TRUE;
}
static WINAPI BOOL tt_SetupDiGetSelectedDevice(HANDLE h, SP_DEVINFO_DATA *dev)
{
    if (dev && !tt_mem_writable(dev, sizeof *dev)) {
        SetRef ref(h);
        if (!ref) return FALSE;
        tt_set_last_error(ERROR_INVALID_USER_BUFFER);
        return FALSE;
    }
    DWORD cb = 0;
    if (dev) memcpy(&cb, dev, 4);
    int sel_ni = -1;
    {
        SetRef ref(h);
        if (!ref) return FALSE;
        if (!dev) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        if (cb != sizeof *dev) { tt_set_last_error(ERROR_INVALID_USER_BUFFER); return FALSE; }
        if (ref->selected_node < 0 ||
            std::find(ref->nodes.begin(), ref->nodes.end(), ref->selected_node) == ref->nodes.end()) {
            tt_set_last_error(ERROR_NO_DEVICE_SELECTED);
            return FALSE;
        }
        sel_ni = ref->selected_node;
    }
    fill_devinfo(dev, sel_ni);
    return TRUE;
}
static WINAPI BOOL tt_SetupDiRemoveDevice(HANDLE h, SP_DEVINFO_DATA *dev)
{
    int ni = -1;
    bool custom = false;
    std::string reg_path, drv_path;
    std::vector<std::string> iface_paths;
    {
        SetRef ref(h);
        if (!ref) return FALSE;
        ni = devinfo_node(ref.get(), dev);
        if (ni < 0) return FALSE;
        if (ref->selected_node == ni) ref->selected_node = -1;
        ref->dev_params.erase(ni);
        ref->dev_cls_params.erase(ni);
        ref->dev_drivers.erase(ni);
        drv_path = dev_key_subpath(ni, 2);
        /* Mark interfaces belonging to this node in this set as SPINT_REMOVED */
        for (ULONG_PTR tok : ref->set_ifaces) {
            IfaceRef ir;
            if (resolve_iface_token(tok, ir) && ir.ni == ni) {
                if (std::find(ref->removed_ifaces.begin(), ref->removed_ifaces.end(), tok) == ref->removed_ifaces.end() &&
                    tt::try_vec_grow(ref->removed_ifaces, ref->removed_ifaces.size() + 1u))
                    ref->removed_ifaces.push_back(tok);
            }
        }
        tt::SysvScopedLock l(nodes_lock);
        if (ni >= 0 && (size_t)ni < nodes.size() && nodes[ni].kind == K_CUSTOM) {
            custom = true;
            reg_path = "SYSTEM\\CurrentControlSet\\Enum\\" + nodes[ni].id;
            nodes[ni].registered = false;
            nodes[ni].present = false;
            nodes[ni].removed = true;
            dev_custom_props.erase(ni);
            iface_custom_props.erase((ULONG_PTR)ni + 1);
            for (size_t ci = 0; ci < custom_ifaces.size(); ci++) {
                if (custom_ifaces[ci].ni == ni) {
                    std::string ip = iface_path_for(nodes[ni], custom_ifaces[ci].cls);
                    if (tt::try_vec_grow(iface_paths, iface_paths.size() + 1u))
                        iface_paths.push_back("SYSTEM\\CurrentControlSet\\Control\\DeviceClasses\\" + guid_str(custom_ifaces[ci].cls) + "\\##?#" + ip.substr(4));
                    custom_ifaces[ci].active = false;
                    custom_ifaces[ci].removed = true;
                    iface_custom_props.erase(CUSTOM_IFACE_TAG | ((ULONG_PTR)ci + 1));
                }
            }
        }
    }
    if (custom) {
        if (!drv_path.empty()) reg_delete_tree(HKEY_LOCAL_MACHINE_, drv_path);
        for (const auto &ip : iface_paths) reg_delete_tree(HKEY_LOCAL_MACHINE_, ip);
        if (!reg_path.empty()) {
            reg_delete_tree(HKEY_LOCAL_MACHINE_, reg_path);
            reg_prune_empty_enum_parents(reg_path);
        }
    }
    return TRUE;
}
static BOOL register_devinfo_locked(DevSet *s, SP_DEVINFO_DATA *dev, bool has_dup, DWORD dup_cb)
{
    int ni = devinfo_node(s, dev);
    if (ni < 0) return FALSE;
    if (has_dup && dup_cb != sizeof(SP_DEVINFO_DATA)) { tt_set_last_error(ERROR_INVALID_USER_BUFFER); return FALSE; }
    std::string reg_path, cls_s;
    bool custom = false;
    {
        tt::SysvScopedLock l(nodes_lock);
        if (ni >= 0 && (size_t)ni < nodes.size()) {
            nodes[ni].registered = true;
            if (nodes[ni].kind == K_CUSTOM) {
                custom = true;
                reg_path = "SYSTEM\\CurrentControlSet\\Enum\\" + nodes[ni].id;
                cls_s = guid_str(nodes[ni].custom_cls);
            }
        }
    }
    if (custom && !reg_path.empty()) {
        HANDLE k = NULL;
        if (reg_open_or_create(HKEY_LOCAL_MACHINE_, reg_path, 0x20006 /* KEY_WRITE */, false, &k) == 0) {
            ((reg_close_t)DEVENUM_CACHED_BUILTIN("advapi32", "RegCloseKey"))(k);
            reg_delete_val(HKEY_LOCAL_MACHINE_, reg_path, "Phantom");
            for (char &ch : cls_s) if ((unsigned char)ch < 128) ch = (char)tolower((unsigned char)ch);
            tt::U16 wcls(cls_s.c_str());
            if (wcls.c_str())
                reg_write_val(HKEY_LOCAL_MACHINE_, reg_path, "ClassGUID", 1 /* REG_SZ */, (const BYTE *)wcls.c_str(), (DWORD)((tt_wcslen(wcls) + 1) * sizeof(WCHAR)));
        }
    }
    return TRUE;
}
static WINAPI BOOL tt_SetupDiRegisterDeviceInfo(HANDLE h, SP_DEVINFO_DATA *dev, DWORD flags, void *cmp_proc, void *cmp_ctx, SP_DEVINFO_DATA *dup)
{
    (void)cmp_proc; (void)cmp_ctx;
    if (flags & ~1u /* SPRDI_FIND_DUPS */) { tt_set_last_error(ERROR_INVALID_FLAGS); return FALSE; }
    DWORD dup_cb = 0;
    if (dup) {
        if (!tt_mem_writable(dup, sizeof *dup)) { tt_set_last_error(ERROR_INVALID_USER_BUFFER); return FALSE; }
        memcpy(&dup_cb, dup, 4);
    }
    SetRef ref(h);
    if (!ref) return FALSE;
    return register_devinfo_locked(ref.get(), dev, dup != nullptr, dup_cb);
}
static WINAPI BOOL tt_SetupDiEnumDeviceInfo(HANDLE h, DWORD index, SP_DEVINFO_DATA *d)
{
    SetRef ref(h);
    if (!ref) return FALSE;
    if (!d || !tt_mem_writable(d, sizeof *d)) { tt_set_last_error(ERROR_INVALID_USER_BUFFER); return FALSE; }
    if (index >= ref->nodes.size()) { tt_set_last_error(ERROR_NO_MORE_ITEMS); return FALSE; }
    DWORD cb = 0; memcpy(&cb, d, 4);
    if (cb != sizeof *d) { tt_set_last_error(ERROR_INVALID_USER_BUFFER); return FALSE; }
    fill_devinfo(d, ref->nodes[index]);
    return TRUE;
}
static WINAPI BOOL tt_SetupDiEnumDeviceInterfaces(HANDLE h, SP_DEVINFO_DATA *dev, const GUID *g, DWORD index, SP_DEVICE_INTERFACE_DATA *out)
{
    SetRef ref(h);
    if (!ref) return FALSE;
    if (!g || !tt_mem_readable(g, sizeof *g)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    GUID gg = load_guid(g);
    DWORD cb = 0;
    if (!out || !tt_mem_writable(out, sizeof *out)) { tt_set_last_error(ERROR_INVALID_USER_BUFFER); return FALSE; }
    memcpy(&cb, out, 4);
    if (cb != sizeof *out) { tt_set_last_error(ERROR_INVALID_USER_BUFFER); return FALSE; }
    int only = -1;
    if (dev && (only = devinfo_node(ref.get(), dev)) < 0) return FALSE;
    if (!dev && !ref->has_ifaces) { tt_set_last_error(ERROR_NO_MORE_ITEMS); return FALSE; }
    auto is_del = [&](ULONG_PTR tok) {
        return std::find(ref->deleted_ifaces.begin(), ref->deleted_ifaces.end(), tok) != ref->deleted_ifaces.end();
    };
    auto is_set_rem = [&](ULONG_PTR tok) {
        return std::find(ref->removed_ifaces.begin(), ref->removed_ifaces.end(), tok) != ref->removed_ifaces.end();
    };
    DWORD k = 0;
    if (ref->has_ifaces) {
        for (ULONG_PTR tok : ref->set_ifaces) {
            if (is_del(tok)) continue;
            IfaceRef ir;
            if (!resolve_iface_token(tok, ir)) continue;
            if (only >= 0 && ir.ni != only) continue;
            if (!tt_guid_eq(ir.cls, gg)) continue;
            if (k++ == index) {
                DWORD iflags = is_set_rem(tok) ? 4u /* SPINT_REMOVED */ : (ir.active ? 1u : 0u);
                SP_DEVICE_INTERFACE_DATA res{ sizeof res, ir.cls, iflags, ir.token };
                memcpy(out, &res, sizeof res);
                return TRUE;
            }
        }
        tt_set_last_error(ERROR_NO_MORE_ITEMS);
        return FALSE;
    }
    for (int ni : ref->nodes) {
        if (only >= 0 && ni != only) continue;
        Node nd = node_copy(ni);
        const GUID *ic = iface_class(nd);
        if (ic && tt_guid_eq(*ic, gg) && !is_del((ULONG_PTR)ni + 1)) {
            if (k++ == index) {
                SP_DEVICE_INTERFACE_DATA res{ sizeof res, gg, nd.present ? 1u /* SPINT_ACTIVE */ : 0u, (ULONG_PTR)ni + 1 };
                memcpy(out, &res, sizeof res);
                return TRUE;
            }
        }
        std::vector<IfaceRef> customs;
        {
            tt::SysvScopedLock l(nodes_lock);
            for (size_t ci = 0; ci < custom_ifaces.size(); ci++) {
                const auto &c = custom_ifaces[ci];
                ULONG_PTR tok = CUSTOM_IFACE_TAG | ((ULONG_PTR)ci + 1);
                if (c.ni == ni && tt_guid_eq(c.cls, gg) && !is_del(tok) && (!c.removed || is_set_rem(tok))) {
                    if (!tt::try_vec_grow(customs, customs.size() + 1u) || !tt::try_alloc_probe(c.ref.size() + 1u)) break;
                    customs.push_back({ c.ni, c.cls, c.ref, c.active && nd.present, tok, c.removed });
                }
            }
        }
        for (const auto &ir : customs) {
            if (k++ == index) {
                DWORD iflags = is_set_rem(ir.token) ? 4u /* SPINT_REMOVED */ : (ir.active ? 1u : 0u);
                SP_DEVICE_INTERFACE_DATA res{ sizeof res, ir.cls, iflags, ir.token };
                memcpy(out, &res, sizeof res);
                return TRUE;
            }
        }
    }
    tt_set_last_error(ERROR_NO_MORE_ITEMS);
    return FALSE;
}
static BOOL create_dev_iface(HANDLE h, SP_DEVINFO_DATA *dev, const GUID *cls, const std::string &ref_str, DWORD flags, SP_DEVICE_INTERFACE_DATA *out)
{
    if (flags) { tt_set_last_error(ERROR_INVALID_FLAGS); return FALSE; }
    SetRef ref(h);
    if (!ref) return FALSE;
    int ni = devinfo_node(ref.get(), dev);
    if (ni < 0) return FALSE;
    if (!cls || !tt_mem_readable(cls, sizeof(GUID))) { tt_set_last_error(ERROR_INVALID_USER_BUFFER); return FALSE; }
    if (!valid_ref_string(ref_str)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    GUID c = load_guid(cls);
    if (out) {
        if (!tt_mem_writable(out, sizeof *out)) { tt_set_last_error(ERROR_INVALID_USER_BUFFER); return FALSE; }
        DWORD cb = 0; memcpy(&cb, out, 4); if (cb != sizeof *out) { tt_set_last_error(ERROR_INVALID_USER_BUFFER); return FALSE; }
    }
    ULONG_PTR tok = 0;
    bool active = false;
    {
        tt::SysvScopedLock l(nodes_lock);
        const GUID *ic = iface_class(nodes[ni]);
        if (ic && tt_guid_eq(*ic, c) && ref_str.empty()) {
            tok = (ULONG_PTR)ni + 1;
            active = nodes[ni].present;
        } else {
            for (size_t ci = 0; ci < custom_ifaces.size(); ci++) {
                if (custom_ifaces[ci].ni == ni && tt_guid_eq(custom_ifaces[ci].cls, c) && !strcasecmp(custom_ifaces[ci].ref.c_str(), ref_str.c_str())) {
                    tok = CUSTOM_IFACE_TAG | ((ULONG_PTR)ci + 1);
                    custom_ifaces[ci].removed = false;
                    active = custom_ifaces[ci].active && nodes[ni].present;
                    break;
                }
            }
            if (!tok) {
                if (!tt::try_vec_grow(custom_ifaces, custom_ifaces.size() + 1u) ||
                    !tt::try_alloc_probe(ref_str.size() + 1u)) {
                    tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                    return FALSE;
                }
                custom_ifaces.push_back({ ni, c, ref_str, false, false });
                tok = CUSTOM_IFACE_TAG | (ULONG_PTR)custom_ifaces.size();
                active = false;
            }
        }
    }
    ref->has_ifaces = true;
    if (std::find(ref->set_ifaces.begin(), ref->set_ifaces.end(), tok) == ref->set_ifaces.end()) {
        if (!tt::try_vec_grow(ref->set_ifaces, ref->set_ifaces.size() + 1u)) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        ref->set_ifaces.push_back(tok);
    }
    ref->deleted_ifaces.erase(std::remove(ref->deleted_ifaces.begin(), ref->deleted_ifaces.end(), tok), ref->deleted_ifaces.end());
    ref->removed_ifaces.erase(std::remove(ref->removed_ifaces.begin(), ref->removed_ifaces.end(), tok), ref->removed_ifaces.end());
    {
        IfaceRef ir{ ni, c, ref_str, active, tok, false };
        HANDLE pk = NULL;
        if (reg_open_or_create(HKEY_LOCAL_MACHINE_, iface_parent_key_path(ir), 0x20006 /* KEY_WRITE */, false, &pk) == 0)
            ((reg_close_t)DEVENUM_CACHED_BUILTIN("advapi32", "RegCloseKey"))(pk);
    }
    if (out) {
        SP_DEVICE_INTERFACE_DATA res{ sizeof res, c, active ? 1u : 0u, tok };
        memcpy(out, &res, sizeof res);
    }
    return TRUE;
}
static WINAPI BOOL tt_SetupDiCreateDeviceInterfaceW(HANDLE h, SP_DEVINFO_DATA *dev, const GUID *cls, const WCHAR *ref, DWORD f, SP_DEVICE_INTERFACE_DATA *out)
{
    if (f) { tt_set_last_error(ERROR_INVALID_FLAGS); return FALSE; }
    std::string rs;
    if (!safe_probe_opt_wstr(ref, rs)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return create_dev_iface(h, dev, cls, rs, f, out);
}
static WINAPI BOOL tt_SetupDiCreateDeviceInterfaceA(HANDLE h, SP_DEVINFO_DATA *dev, const GUID *cls, const char *ref, DWORD f, SP_DEVICE_INTERFACE_DATA *out)
{
    std::string rs;
    if (!safe_probe_opt_astr(ref, rs)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return create_dev_iface(h, dev, cls, rs, f, out);
}
static WINAPI BOOL tt_SetupDiDeleteDeviceInterfaceData(HANDLE h, SP_DEVICE_INTERFACE_DATA *ifd)
{
    SetRef ref(h);
    if (!ref) return FALSE;
    IfaceRef ir;
    if (!iface_lookup(ref.get(), ifd, ir)) return FALSE;
    if (!tt::try_vec_grow(ref->deleted_ifaces, ref->deleted_ifaces.size() + 1u)) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    ref->deleted_ifaces.push_back(ir.token);
    return TRUE;
}
static WINAPI BOOL tt_SetupDiRemoveDeviceInterface(HANDLE h, SP_DEVICE_INTERFACE_DATA *ifd)
{
    if (ifd && !tt_mem_writable(ifd, sizeof *ifd)) {
        SetRef ref(h);
        if (!ref) return FALSE;
        tt_set_last_error(ERROR_INVALID_USER_BUFFER);
        return FALSE;
    }
    IfaceRef ir;
    {
        SetRef ref(h);
        if (!ref) return FALSE;
        if (!iface_lookup(ref.get(), ifd, ir)) return FALSE;
        tt::SysvScopedLock l(nodes_lock);
        if (ir.token & CUSTOM_IFACE_TAG) {
            if (std::find(ref->removed_ifaces.begin(), ref->removed_ifaces.end(), ir.token) == ref->removed_ifaces.end()) {
                if (!tt::try_vec_grow(ref->removed_ifaces, ref->removed_ifaces.size() + 1u)) {
                    tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                    return FALSE;
                }
                ref->removed_ifaces.push_back(ir.token);
            }
            size_t ci = (size_t)(ir.token & ~CUSTOM_IFACE_TAG) - 1;
            if (ci < custom_ifaces.size()) {
                custom_ifaces[ci].active = false;
                custom_ifaces[ci].removed = true;
            }
        } else {
            if (!tt::try_vec_grow(ref->deleted_ifaces, ref->deleted_ifaces.size() + 1u)) {
                tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                return FALSE;
            }
            ref->deleted_ifaces.push_back(ir.token);
        }
        iface_custom_props.erase(ir.token);
    }
    if (tt_elevated) reg_delete_tree(HKEY_LOCAL_MACHINE_, iface_reg_key_path(ir));
    SP_DEVICE_INTERFACE_DATA copy;
    memcpy(&copy, ifd, sizeof copy);
    copy.Flags = (copy.Flags & ~1u /* SPINT_ACTIVE */) | 4u /* SPINT_REMOVED */;
    memcpy(ifd, &copy, sizeof copy);
    return TRUE;
}
static BOOL iface_detail(HANDLE h, SP_DEVICE_INTERFACE_DATA *ifd, void *detail, DWORD size, DWORD *req, SP_DEVINFO_DATA *dev, bool wide)
{
    DWORD hdr = wide ? DETAIL_W_SIZE : DETAIL_A_SIZE;
    DWORD det_cb = 0, dev_cb = 0;
    bool det_ok = true, dev_ok = true;
    if (detail) {
        if (size < hdr || !tt_mem_readable(detail, 4)) det_ok = false;
        else memcpy(&det_cb, detail, 4);
    }
    if (dev) {
        if (!tt_mem_writable(dev, sizeof *dev)) dev_ok = false;
        else memcpy(&dev_cb, dev, 4);
    }
    bool req_ok = !req || tt_mem_writable(req, sizeof *req);
    IfaceRef ir;
    {
        SetRef ref(h);
        if (!ref) return FALSE;
        if (!detail && size) { tt_set_last_error(ERROR_INVALID_USER_BUFFER); return FALSE; }
        if (detail && (!det_ok || det_cb != hdr)) { tt_set_last_error(ERROR_INVALID_USER_BUFFER); return FALSE; }
        if (!iface_lookup(ref.get(), ifd, ir)) return FALSE;
        if (dev && (!dev_ok || dev_cb != sizeof *dev)) { tt_set_last_error(ERROR_INVALID_USER_BUFFER); return FALSE; }
        if (!req_ok) { tt_set_last_error(ERROR_INVALID_USER_BUFFER); return FALSE; }
    }
    std::string path = iface_path_for(node_copy(ir.ni), ir.cls, ir.ref);
    for (char &ch : path) if ((unsigned char)ch < 128) ch = (char)tolower((unsigned char)ch);
    DWORD need = wide ? 4 + put_w(path, NULL, 0) * 2 : 4 + put_a(path, NULL, 0);
    if (need < hdr) need = hdr;
    if (req) *req = need;
    if (dev) fill_devinfo(dev, ir.ni);
    if (size < need) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    if (!tt_mem_writable(detail, need)) { tt_set_last_error(ERROR_INVALID_USER_BUFFER); return FALSE; }
    if (wide) {
        DWORD wc = put_w(path, NULL, 0);
        std::vector<WCHAR> tmp(wc);
        put_w(path, tmp.data(), wc);
        memcpy((char *)detail + 4, tmp.data(), (size_t)wc * 2);
    } else put_a(path, (char *)detail + 4, size - 4);
    return TRUE;
}
static WINAPI BOOL tt_SetupDiGetDeviceInterfaceDetailW(HANDLE h, SP_DEVICE_INTERFACE_DATA *i, void *d, DWORD n, DWORD *r, SP_DEVINFO_DATA *dev) { return iface_detail(h, i, d, n, r, dev, true); }
static WINAPI BOOL tt_SetupDiGetDeviceInterfaceDetailA(HANDLE h, SP_DEVICE_INTERFACE_DATA *i, void *d, DWORD n, DWORD *r, SP_DEVINFO_DATA *dev) { return iface_detail(h, i, d, n, r, dev, false); }

static BOOL instance_id(HANDLE h, SP_DEVINFO_DATA *dev, void *buf, DWORD size, DWORD *req, bool wide)
{
    if (req && !tt_mem_writable(req, sizeof *req)) { tt_set_last_error(ERROR_INVALID_USER_BUFFER); return FALSE; }
    int ni = -1;
    {
        SetRef ref(h);
        if (!ref) return FALSE;
        ni = devinfo_node(ref.get(), dev);
        if (ni < 0) return FALSE;
    }
    Node nd = node_copy(ni);
    if (nd.removed) { tt_set_last_error(ERROR_NO_SUCH_DEVINST); return FALSE; }
    if (!buf && size) { tt_set_last_error(ERROR_INVALID_USER_BUFFER); return FALSE; }
    std::string id = nd.id;
    DWORD need = wide ? put_w(id, NULL, 0) : put_a(id, NULL, 0);
    if (req) *req = need;
    if (!buf || size < need) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    if (!tt_mem_writable(buf, (size_t)need * (wide ? sizeof(WCHAR) : 1u))) { tt_set_last_error(ERROR_INVALID_USER_BUFFER); return FALSE; }
    if (wide) put_w(id, (WCHAR *)buf, size); else put_a(id, (char *)buf, size);
    return TRUE;
}
static WINAPI BOOL tt_SetupDiGetDeviceInstanceIdW(HANDLE h, SP_DEVINFO_DATA *d, WCHAR *b, DWORD n, DWORD *r) { return instance_id(h, d, b, n, r, true); }
static WINAPI BOOL tt_SetupDiGetDeviceInstanceIdA(HANDLE h, SP_DEVINFO_DATA *d, char *b, DWORD n, DWORD *r) { return instance_id(h, d, b, n, r, false); }

static BOOL registry_property(HANDLE h, SP_DEVINFO_DATA *dev, DWORD prop, DWORD *type, BYTE *buf, DWORD size, DWORD *req, bool wide)
{
    int ni;
    {
        SetRef ref(h);
        if (!ref) return FALSE;
        ni = devinfo_node(ref.get(), dev);
        if (ni < 0) return FALSE;
    }
    DWORD err = dev_reg_prop_get(ni, prop, type, buf, size, req, wide);
    if (err) { tt_set_last_error(err); return FALSE; }
    tt_set_last_error(0);
    return TRUE;
}
static WINAPI BOOL tt_SetupDiGetDeviceRegistryPropertyW(HANDLE h, SP_DEVINFO_DATA *d, DWORD p, DWORD *t, BYTE *b, DWORD n, DWORD *r) { return registry_property(h, d, p, t, b, n, r, true); }
static WINAPI BOOL tt_SetupDiGetDeviceRegistryPropertyA(HANDLE h, SP_DEVINFO_DATA *d, DWORD p, DWORD *t, BYTE *b, DWORD n, DWORD *r) { return registry_property(h, d, p, t, b, n, r, false); }
static BOOL set_registry_property(HANDLE h, SP_DEVINFO_DATA *dev, DWORD prop, const BYTE *buf, DWORD size, bool wide)
{
    int ni;
    {
        SetRef ref(h);
        if (!ref) return FALSE;
        ni = devinfo_node(ref.get(), dev);
        if (ni < 0) return FALSE;
    }
    DWORD err = dev_reg_prop_set(ni, prop, buf, size, wide);
    if (err) { tt_set_last_error(err); return FALSE; }
    tt_set_last_error(0);
    return TRUE;
}
static WINAPI BOOL tt_SetupDiSetDeviceRegistryPropertyW(HANDLE h, SP_DEVINFO_DATA *d, DWORD p, const BYTE *b, DWORD n) { return set_registry_property(h, d, p, b, n, true); }
static WINAPI BOOL tt_SetupDiSetDeviceRegistryPropertyA(HANDLE h, SP_DEVINFO_DATA *d, DWORD p, const BYTE *b, DWORD n) { return set_registry_property(h, d, p, b, n, false); }

static BOOL custom_device_property(HANDLE h, SP_DEVINFO_DATA *dev, const char *name_a, const WCHAR *name_w, DWORD flags, DWORD *type, BYTE *buf, DWORD size, DWORD *req, bool wide)
{
    if (flags & ~1u /* DICUSTOMDEVPROP_MERGE_MULTISZ */) { tt_set_last_error(ERROR_INVALID_FLAGS); return FALSE; }
    int ni;
    {
        SetRef ref(h);
        if (!ref) return FALSE;
        ni = devinfo_node(ref.get(), dev);
        if (ni < 0) return FALSE;
    }
    if (wide ? !name_w : !name_a) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    std::string name;
    if (!(wide ? safe_probe_wstr(name_w, name) : safe_probe_astr(name_a, name))) { tt_set_last_error(ERROR_INVALID_USER_BUFFER); return FALSE; }
    DWORD err = dev_custom_prop_get(ni, name, flags, type, buf, size, req, wide);
    if (err) { tt_set_last_error(err); return FALSE; }
    return TRUE;
}
static WINAPI BOOL tt_SetupDiGetCustomDevicePropertyW(HANDLE h, SP_DEVINFO_DATA *dev, const WCHAR *name, DWORD flags, DWORD *type, BYTE *buf, DWORD size, DWORD *req)
{ return custom_device_property(h, dev, nullptr, name, flags, type, buf, size, req, true); }
static WINAPI BOOL tt_SetupDiGetCustomDevicePropertyA(HANDLE h, SP_DEVINFO_DATA *dev, const char *name, DWORD flags, DWORD *type, BYTE *buf, DWORD size, DWORD *req)
{ return custom_device_property(h, dev, name, nullptr, flags, type, buf, size, req, false); }

static BOOL return_prop(bool found, Prop &p, DEVPROPTYPE *type, BYTE *buf, DWORD size, DWORD *req, DWORD flags)
{
    if (flags) { tt_set_last_error(ERROR_INVALID_FLAGS); return FALSE; }
    if (!type || !tt_mem_writable(type, sizeof(DEVPROPTYPE)) || (req && !tt_mem_writable(req, sizeof(DWORD))) || (!buf && size)) {
        tt_set_last_error(ERROR_INVALID_USER_BUFFER); return FALSE;
    }
    if (!found) { tt_set_last_error(ERROR_NOT_FOUND_); return FALSE; }
    *type = p.type;
    if (req) *req = (DWORD)p.d.size();
    if (size < p.d.size()) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    if (!p.d.empty()) {
        if (!tt_mem_writable(buf, p.d.size())) { tt_set_last_error(ERROR_INVALID_USER_BUFFER); return FALSE; }
        memcpy(buf, p.d.data(), p.d.size());
    }
    tt_set_last_error(0);
    return TRUE;
}
static BOOL return_prop_keys(const std::vector<DEVPROPKEY> &ks, DEVPROPKEY *out, DWORD cap, DWORD *req)
{
    if ((!out && cap) || (req && !tt_mem_writable(req, sizeof(DWORD)))) { tt_set_last_error(ERROR_INVALID_USER_BUFFER); return FALSE; }
    if (req) *req = (DWORD)ks.size();
    if (cap < ks.size()) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    if (!ks.empty() && out) {
        size_t bytes = ks.size() * sizeof(DEVPROPKEY);
        if (!tt_mem_writable(out, bytes)) { tt_set_last_error(ERROR_INVALID_USER_BUFFER); return FALSE; }
        memcpy(out, ks.data(), bytes);
    }
    tt_set_last_error(0);
    return TRUE;
}
static WINAPI BOOL tt_SetupDiGetDevicePropertyW(HANDLE h, SP_DEVINFO_DATA *dev, const DEVPROPKEY *key, DEVPROPTYPE *type, BYTE *buf, DWORD size, DWORD *req, DWORD flags)
{
    int ni;
    {
        SetRef ref(h);
        if (!ref) return FALSE;
        ni = devinfo_node(ref.get(), dev);
        if (ni < 0) return FALSE;
    }
    if (!key) { tt_set_last_error(ERROR_INVALID_DATA); return FALSE; }
    if (!tt_mem_readable(key, sizeof(DEVPROPKEY))) { tt_set_last_error(ERROR_INVALID_USER_BUFFER); return FALSE; }
    DEVPROPKEY k = load_propkey(key);
    Prop p;
    return return_prop(node_prop(ni, k, p), p, type, buf, size, req, flags);
}
static WINAPI BOOL tt_SetupDiSetDevicePropertyW(HANDLE h, SP_DEVINFO_DATA *dev, const DEVPROPKEY *key, DEVPROPTYPE type, const BYTE *buf, DWORD size, DWORD flags)
{
    int ni;
    {
        SetRef ref(h);
        if (!ref) return FALSE;
        ni = devinfo_node(ref.get(), dev);
        if (ni < 0) return FALSE;
    }
    if (flags) { tt_set_last_error(ERROR_INVALID_FLAGS); return FALSE; }
    if (!key) { tt_set_last_error(ERROR_INVALID_DATA); return FALSE; }
    if (!tt_mem_readable(key, sizeof(DEVPROPKEY))) { tt_set_last_error(ERROR_INVALID_USER_BUFFER); return FALSE; }
    if (!buf && size) { tt_set_last_error(ERROR_INVALID_USER_BUFFER); return FALSE; }
    if (size && !tt_mem_readable(buf, size)) { tt_set_last_error(ERROR_INVALID_USER_BUFFER); return FALSE; }
    if (!tt_elevated) { tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE; }
    DEVPROPKEY k = load_propkey(key);
    const RegPropSpec *reg_sp = nullptr;
    bool is_inbuilt_ro = false;
    if (tt_guid_eq(k.fmtid, DEVPKEY_INSTANCEID) && k.pid == 256) is_inbuilt_ro = true;
    if (tt_guid_eq(k.fmtid, DEVPKEY_RELATIONS) || tt_guid_eq(k.fmtid, DEVPKEY_CONTAINER)) is_inbuilt_ro = true;
    static const GUID DEVPKEY_BUSREPORTED = { 0x540b947e, 0x8b40, 0x45bc, { 0xa8, 0xa2, 0x6a, 0x0b, 0x89, 0x4c, 0xbd, 0xa2 } };
    if (tt_guid_eq(k.fmtid, DEVPKEY_BUSREPORTED) && k.pid == 4) is_inbuilt_ro = true;
    if (tt_guid_eq(k.fmtid, DEVPKEY_DEVICE)) {
        for (DWORD sp = 0; sp < 0x25; sp++) {
            if (dev_reg_specs[sp].devprop_pid == k.pid) {
                if (dev_reg_specs[sp].writable && dev_reg_specs[sp].name) reg_sp = &dev_reg_specs[sp];
                else is_inbuilt_ro = true;
                break;
            }
        }
    }
    if (type == DEVPROP_TYPE_EMPTY || type == 1 /* DEVPROP_TYPE_NULL */) {
        if (size != 0) { tt_set_last_error(buf ? (DWORD)ERROR_INVALID_DATA : (DWORD)ERROR_INVALID_USER_BUFFER); return FALSE; }
        if (is_inbuilt_ro) { tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE; }
        bool deleted = false;
        if (reg_sp) {
            bool existed = false;
            LONG r = reg_delete_val(HKEY_LOCAL_MACHINE_, dev_reg_key_path(node_copy(ni)), reg_sp->name, &existed);
            if (r == 0) deleted = existed;
            else if (r != 2 /* ERROR_FILE_NOT_FOUND */ && r != 3) { tt_set_last_error((DWORD)r); return FALSE; }
        }
        if (tt_cfgmgr_delete_custom_devnode_prop(node_copy(ni).id.c_str(), &k.fmtid, k.pid))
            deleted = true;
        {
            tt::SysvScopedLock l(nodes_lock);
            auto it = dev_custom_props.find(ni);
            if (it != dev_custom_props.end()) {
                if (it->second.erase(k) > 0) deleted = true;
                if (it->second.empty()) dev_custom_props.erase(it);
            }
        }
        if (!deleted) { tt_set_last_error(ERROR_NOT_FOUND_); return FALSE; }
        tt_set_last_error(0);
        return TRUE;
    }
    if (!buf) { tt_set_last_error(ERROR_INVALID_USER_BUFFER); return FALSE; }
    if (!valid_devprop_type_size(type, buf, size)) { tt_set_last_error(ERROR_INVALID_DATA); return FALSE; }
    if (is_inbuilt_ro) {
        if (tt_guid_eq(k.fmtid, DEVPKEY_DEVICE) && k.pid == 38 /* SPDRP_BASE_CONTAINERID */) {
            tt_set_last_error(ERROR_INVALID_REG_PROPERTY);
            return FALSE;
        }
        Prop cur;
        if (node_prop(ni, k, cur) && cur.type == type && cur.d.size() == size && (!size || !memcmp(cur.d.data(), buf, size))) {
            tt_set_last_error(0);
            return TRUE;
        }
        tt_set_last_error(ERROR_ACCESS_DENIED);
        return FALSE;
    }
    if (reg_sp) {
        DEVPROPTYPE want = reg_sp->devprop_type ? reg_sp->devprop_type : reg_to_devprop_type(reg_sp->reg_type);
        if (type == want) {
            LONG r = 0;
            if (want == DEVPROP_TYPE_BOOLEAN) {
                DWORD dw = (size >= 1 && buf[0]) ? 1u : 0u;
                r = reg_write_val(HKEY_LOCAL_MACHINE_, dev_reg_key_path(node_copy(ni)), reg_sp->name, 4 /* REG_DWORD */, (const BYTE *)&dw, 4);
            } else if (want == DEVPROP_TYPE_GUID && reg_sp->reg_type == 1 && size == sizeof(GUID)) {
                GUID g{}; memcpy(&g, buf, sizeof g);
                std::string gs = guid_str(g, false);
                DWORD wn = put_w(gs, NULL, 0);
                std::vector<WCHAR> w(wn);
                put_w(gs, w.data(), wn);
                r = reg_write_val(HKEY_LOCAL_MACHINE_, dev_reg_key_path(node_copy(ni)), reg_sp->name, 1 /* REG_SZ */, (const BYTE *)w.data(), wn * 2);
                if (r == 0 && k.pid == 10) {
                    tt::SysvScopedLock l(nodes_lock);
                    if (ni >= 0 && (size_t)ni < nodes.size() && nodes[ni].kind == K_CUSTOM) { nodes[ni].custom_cls = g; classes_gen++; }
                }
            } else {
                r = reg_write_val(HKEY_LOCAL_MACHINE_, dev_reg_key_path(node_copy(ni)), reg_sp->name, reg_sp->reg_type, buf, size);
            }
            if (r) { tt_set_last_error((DWORD)r); return FALSE; }
            tt_cfgmgr_delete_custom_devnode_prop(node_copy(ni).id.c_str(), &k.fmtid, k.pid);
            tt::SysvScopedLock l(nodes_lock);
            auto it = dev_custom_props.find(ni);
            if (it != dev_custom_props.end()) {
                it->second.erase(k);
                if (it->second.empty()) dev_custom_props.erase(it);
            }
            tt_set_last_error(0);
            return TRUE;
        }
    }
    Prop p;
    p.type = type;
    if (size) {
        if ((size_t)size > p.d.max_size() || !tt::try_alloc_probe(size)) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        p.d.assign(buf, buf + size);
    }
    tt_cfgmgr_delete_custom_devnode_prop(node_copy(ni).id.c_str(), &k.fmtid, k.pid);
    {
        tt::SysvScopedLock l(nodes_lock);
        if (!tt::try_alloc_probe(sizeof(std::pair<const int, std::map<DEVPROPKEY, Prop, DevPropKeyLess>>) +
                                 sizeof(std::pair<const DEVPROPKEY, Prop>) + 128u)) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        dev_custom_props[ni][k] = std::move(p);
    }
    tt_set_last_error(0);
    return TRUE;
}
static WINAPI BOOL tt_SetupDiGetDevicePropertyKeys(HANDLE h, SP_DEVINFO_DATA *dev, DEVPROPKEY *keys, DWORD count, DWORD *req, DWORD flags)
{
    int ni;
    {
        SetRef ref(h);
        if (!ref) return FALSE;
        ni = devinfo_node(ref.get(), dev);
        if (ni < 0) return FALSE;
    }
    if (flags) { tt_set_last_error(ERROR_INVALID_FLAGS); return FALSE; }
    return return_prop_keys(collect_node_prop_keys(ni), keys, count, req);
}
static WINAPI BOOL tt_SetupDiGetDeviceInterfacePropertyW(HANDLE h, SP_DEVICE_INTERFACE_DATA *ifd, const DEVPROPKEY *key, DEVPROPTYPE *type, BYTE *buf, DWORD size, DWORD *req, DWORD flags)
{
    IfaceRef ir;
    {
        SetRef ref(h);
        if (!ref) return FALSE;
        if (!iface_lookup(ref.get(), ifd, ir)) return FALSE;
    }
    if (!key || !tt_mem_readable(key, sizeof(DEVPROPKEY))) { tt_set_last_error(ERROR_INVALID_USER_BUFFER); return FALSE; }
    DEVPROPKEY k = load_propkey(key);
    Prop p;
    return return_prop(iface_prop_ref(ir, k, p), p, type, buf, size, req, flags);
}
static WINAPI BOOL tt_SetupDiSetDeviceInterfacePropertyW(HANDLE h, SP_DEVICE_INTERFACE_DATA *ifd, const DEVPROPKEY *key, DEVPROPTYPE type, const BYTE *buf, DWORD size, DWORD flags)
{
    IfaceRef ir;
    {
        SetRef ref(h);
        if (!ref) return FALSE;
        if (!iface_lookup(ref.get(), ifd, ir)) return FALSE;
    }
    if (flags) { tt_set_last_error(ERROR_INVALID_FLAGS); return FALSE; }
    if (!key) { tt_set_last_error(ERROR_INVALID_DATA); return FALSE; }
    if (!tt_mem_readable(key, sizeof(DEVPROPKEY))) { tt_set_last_error(ERROR_INVALID_USER_BUFFER); return FALSE; }
    if (!buf && size) { tt_set_last_error(ERROR_INVALID_USER_BUFFER); return FALSE; }
    if (size && !tt_mem_readable(buf, size)) { tt_set_last_error(ERROR_INVALID_USER_BUFFER); return FALSE; }
    if (!tt_elevated) { tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE; }
    DEVPROPKEY k = load_propkey(key);
    if (tt_guid_eq(k.fmtid, DEVPKEY_IFACE) && k.pid == 3 /* DEVPKEY_DeviceInterface_Enabled */) {
        if ((type == DEVPROP_TYPE_EMPTY || type == 1 /* DEVPROP_TYPE_NULL */) && size == 0) {
            tt_set_last_error(ERROR_ACCESS_DENIED);
            return FALSE;
        }
        if (type != DEVPROP_TYPE_BOOLEAN || !buf || size != 1 || (*buf != 0 && *buf != 0xFF)) {
            tt_set_last_error(ERROR_INVALID_DATA);
            return FALSE;
        }
        BYTE cur = ir.active ? 0xFF : 0;
        if (*buf != cur) { tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE; }
        tt_set_last_error(0);
        return TRUE;
    }
    if (type == DEVPROP_TYPE_EMPTY || type == 1 /* DEVPROP_TYPE_NULL */) {
        if (size != 0) { tt_set_last_error(buf ? (DWORD)ERROR_INVALID_DATA : (DWORD)ERROR_INVALID_USER_BUFFER); return FALSE; }
        tt::SysvScopedLock l(nodes_lock);
        auto it = iface_custom_props.find(ir.token);
        if (it != iface_custom_props.end()) {
            it->second.erase(k);
            if (it->second.empty()) iface_custom_props.erase(it);
        }
        return TRUE;
    }
    if (!buf || !size || !valid_devprop_type_size(type, buf, size)) { tt_set_last_error(ERROR_INVALID_DATA); return FALSE; }
    Prop p;
    p.type = type;
    if (size) {
        if ((size_t)size > p.d.max_size() || !tt::try_alloc_probe(size)) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        p.d.assign(buf, buf + size);
    }
    {
        tt::SysvScopedLock l(nodes_lock);
        if (!tt::try_alloc_probe(sizeof(std::pair<const ULONG_PTR, std::map<DEVPROPKEY, Prop, DevPropKeyLess>>) +
                                 sizeof(std::pair<const DEVPROPKEY, Prop>) + 128u)) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        iface_custom_props[ir.token][k] = std::move(p);
    }
    return TRUE;
}
static WINAPI BOOL tt_SetupDiGetDeviceInterfacePropertyKeys(HANDLE h, SP_DEVICE_INTERFACE_DATA *ifd, DEVPROPKEY *keys, DWORD count, DWORD *req, DWORD flags)
{
    IfaceRef ir;
    {
        SetRef ref(h);
        if (!ref) return FALSE;
        if (!iface_lookup(ref.get(), ifd, ir)) return FALSE;
    }
    if (flags) { tt_set_last_error(ERROR_INVALID_FLAGS); return FALSE; }
    return return_prop_keys(collect_iface_prop_keys(ir), keys, count, req);
}
[[gnu::noinline]] static WINAPI BOOL tt_SetupDiGetClassPropertyExW(const GUID *cls, const DEVPROPKEY *key, DEVPROPTYPE *type, BYTE *buf, DWORD size, DWORD *req, DWORD flags, const WCHAR *machine, void *res)
{
    (void)res;
    std::string ms;
    if (!safe_probe_opt_wstr(machine, ms)) { tt_set_last_error(ERROR_INVALID_USER_BUFFER); return FALSE; }
    if (!is_local_machine(ms)) { tt_set_last_error(ERROR_INVALID_MACHINENAME); return FALSE; }
    if (!cls || !key) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!tt_mem_readable(cls, sizeof(GUID)) || !tt_mem_readable(key, sizeof(DEVPROPKEY))) { tt_set_last_error(ERROR_INVALID_USER_BUFFER); return FALSE; }
    if (flags != 1 /* DICLASSPROP_INSTALLER */ && flags != 2 /* DICLASSPROP_INTERFACE */) { tt_set_last_error(ERROR_INVALID_FLAGS); return FALSE; }
    GUID c = load_guid(cls);
    DEVPROPKEY k = load_propkey(key);
    bool iface = (flags == 2);
    if (!class_exists(c, iface)) { tt_set_last_error(ERROR_INVALID_CLASS); return FALSE; }
    Prop p;
    return return_prop(class_prop(c, iface, k, p), p, type, buf, size, req, 0);
}
static WINAPI BOOL tt_SetupDiGetClassPropertyW(const GUID *cls, const DEVPROPKEY *key, DEVPROPTYPE *type, BYTE *buf, DWORD size, DWORD *req, DWORD flags)
{ return tt_SetupDiGetClassPropertyExW(cls, key, type, buf, size, req, flags, NULL, NULL); }
static WINAPI BOOL tt_SetupDiGetClassPropertyKeysExW(const GUID *cls, DEVPROPKEY *keys, DWORD count, DWORD *req, DWORD flags, const WCHAR *machine, void *res)
{
    (void)res;
    std::string ms;
    if (!safe_probe_opt_wstr(machine, ms)) { tt_set_last_error(ERROR_INVALID_USER_BUFFER); return FALSE; }
    if (!is_local_machine(ms)) { tt_set_last_error(ERROR_INVALID_MACHINENAME); return FALSE; }
    if (!cls) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!tt_mem_readable(cls, sizeof(GUID))) { tt_set_last_error(ERROR_INVALID_USER_BUFFER); return FALSE; }
    if (flags != 1 && flags != 2) { tt_set_last_error(ERROR_INVALID_FLAGS); return FALSE; }
    GUID c = load_guid(cls);
    bool iface = (flags == 2);
    if (!class_exists(c, iface)) { tt_set_last_error(ERROR_INVALID_CLASS); return FALSE; }
    return return_prop_keys(collect_class_prop_keys(c, iface), keys, count, req);
}
static WINAPI BOOL tt_SetupDiGetClassPropertyKeys(const GUID *cls, DEVPROPKEY *keys, DWORD count, DWORD *req, DWORD flags)
{ return tt_SetupDiGetClassPropertyKeysExW(cls, keys, count, req, flags, NULL, NULL); }
static BOOL get_class_reg_prop(const GUID *cls, DWORD prop, DWORD *type, BYTE *buf, DWORD size, DWORD *req, const std::string &machine, bool wide)
{
    if (!is_local_machine(machine)) { tt_set_last_error(ERROR_INVALID_MACHINENAME); return FALSE; }
    if (!cls) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!tt_mem_readable(cls, sizeof(GUID))) { tt_set_last_error(ERROR_INVALID_USER_BUFFER); return FALSE; }
    GUID c = load_guid(cls);
    DWORD err = class_reg_prop_get(c, prop, type, buf, size, req, wide);
    if (err) { tt_set_last_error(err); return FALSE; }
    tt_set_last_error(0);
    return TRUE;
}
static BOOL set_class_reg_prop(const GUID *cls, DWORD prop, const BYTE *buf, DWORD size, const std::string &machine, bool wide)
{
    if (!is_local_machine(machine)) { tt_set_last_error(ERROR_INVALID_MACHINENAME); return FALSE; }
    if (!cls) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!tt_mem_readable(cls, sizeof(GUID))) { tt_set_last_error(ERROR_INVALID_USER_BUFFER); return FALSE; }
    GUID c = load_guid(cls);
    DWORD err = class_reg_prop_set(c, prop, buf, size, wide);
    if (err) { tt_set_last_error(err); return FALSE; }
    return TRUE;
}
static WINAPI BOOL tt_SetupDiGetClassRegistryPropertyW(const GUID *c, DWORD p, DWORD *t, BYTE *b, DWORD s, DWORD *r, const WCHAR *m, void *res)
{ if (res) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; } if (!c) { tt_set_last_error(0xE0000209u /* ERROR_INVALID_REG_PROPERTY */); return FALSE; } std::string ms; if (!safe_probe_opt_wstr(m, ms)) { tt_set_last_error(ERROR_INVALID_USER_BUFFER); return FALSE; } return get_class_reg_prop(c, p, t, b, s, r, ms, true); }
static WINAPI BOOL tt_SetupDiGetClassRegistryPropertyA(const GUID *c, DWORD p, DWORD *t, BYTE *b, DWORD s, DWORD *r, const char *m, void *res)
{ if (res) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; } if (!c) { tt_set_last_error(0xE0000209u /* ERROR_INVALID_REG_PROPERTY */); return FALSE; } std::string ms; if (!safe_probe_opt_astr(m, ms)) { tt_set_last_error(ERROR_INVALID_USER_BUFFER); return FALSE; } return get_class_reg_prop(c, p, t, b, s, r, ms, false); }
static WINAPI BOOL tt_SetupDiSetClassRegistryPropertyW(const GUID *c, DWORD p, const BYTE *b, DWORD s, const WCHAR *m, void *res)
{ if (res) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; } std::string ms; if (!safe_probe_opt_wstr(m, ms)) { tt_set_last_error(ERROR_INVALID_USER_BUFFER); return FALSE; } return set_class_reg_prop(c, p, b, s, ms, true); }
static WINAPI BOOL tt_SetupDiSetClassRegistryPropertyA(const GUID *c, DWORD p, const BYTE *b, DWORD s, const char *m, void *res)
{ if (res) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; } std::string ms; if (!safe_probe_opt_astr(m, ms)) { tt_set_last_error(ERROR_INVALID_USER_BUFFER); return FALSE; } return set_class_reg_prop(c, p, b, s, ms, false); }

static BOOL open_devinfo(HANDLE h, const std::string &id, DWORD flags, SP_DEVINFO_DATA *out)
{
    if (flags & ~6u /* DIOD_INHERIT_CLASSDRVS | DIOD_CANCEL_REMOVE */) { tt_set_last_error(ERROR_INVALID_FLAGS); return FALSE; }
    SetRef ref(h);
    if (!ref) return FALSE;
    if (!valid_devinst_id(id)) { tt_set_last_error(ERROR_INVALID_DEVINST_NAME); return FALSE; }
    sync_nodes();
    prune_deleted_custom_nodes();
    int ni = find_id(id.c_str());
    if (ni < 1) {
        /* Also check HKLM\SYSTEM\CurrentControlSet\Enum\<id> created externally via RegCreateKey */
        std::string uid = id;
        for (char &ch : uid) if ((unsigned char)ch < 128) ch = (char)toupper((unsigned char)ch);
        std::string rpath = "SYSTEM\\CurrentControlSet\\Enum\\" + uid;
        HANDLE ek = NULL;
        if (reg_open_or_create(HKEY_LOCAL_MACHINE_, rpath, 0x20019 /* KEY_READ */, true, &ek) == 0) {
            ((reg_close_t)DEVENUM_CACHED_BUILTIN("advapi32", "RegCloseKey"))(ek);
            DWORD pt = 0; std::vector<uint8_t> pv;
            if (reg_read_val(HKEY_LOCAL_MACHINE_, rpath, "Phantom", &pt, pv) && pt == 4 && pv.size() >= 4) {
                DWORD ph = 0; memcpy(&ph, pv.data(), 4);
                if (ph == 1) { tt_set_last_error(ERROR_NO_SUCH_DEVINST); return FALSE; }
            }
            GUID kcls{};
            DWORD ct = 0; std::vector<uint8_t> cv;
            if (reg_read_val(HKEY_LOCAL_MACHINE_, rpath, "ClassGUID", &ct, cv) && reg_is_string(ct) && cv.size() >= 2) {
                cv.push_back(0); cv.push_back(0);
                std::string gs = w2s((const WCHAR *)cv.data());
                parse_guid(gs, kcls);
            }
            if (ref->has_cls && !tt_guid_eq(ref->cls, kcls)) { tt_set_last_error(ERROR_CLASS_MISMATCH); return FALSE; }
            {
                tt::SysvScopedLock l(nodes_lock);
                if (nodes.empty()) {
                    if (!tt::try_vec_grow(nodes, 1u)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
                    nodes.push_back({ "HTREE\\ROOT\\0", -1, K_ROOT, -1, -1, true, true, nullptr, nullptr, nullptr });
                }
                if (!tt::try_vec_grow(nodes, nodes.size() + 1u)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
                Node nd{ uid, 0, K_CUSTOM, -1, -1, true, true, nullptr, nullptr, nullptr, kcls, "", true };
                nodes.push_back(std::move(nd));
                ni = (int)nodes.size() - 1;
            }
        } else {
            tt_set_last_error(ERROR_NO_SUCH_DEVINST);
            return FALSE;
        }
    } else {
        Node nd = node_copy(ni);
        if (!nd.registered) { tt_set_last_error(ERROR_NO_SUCH_DEVINST); return FALSE; }
        Info info; node_info(nd, info);
        if (ref->has_cls && !tt_guid_eq(ref->cls, info.cls)) { tt_set_last_error(ERROR_CLASS_MISMATCH); return FALSE; }
    }
    add_to_set(ref.get(), ni);
    if (out) {
        if (!tt_mem_writable(out, sizeof *out)) { tt_set_last_error(ERROR_INVALID_USER_BUFFER); return FALSE; }
        DWORD cb = 0; memcpy(&cb, out, 4);
        if (cb != sizeof *out) { tt_set_last_error(ERROR_INVALID_USER_BUFFER); return FALSE; }
        fill_devinfo(out, ni);
    }
    tt_set_last_error(0);
    return TRUE;
}
static WINAPI BOOL tt_SetupDiOpenDeviceInfoW(HANDLE h, const WCHAR *id, HWND p, DWORD f, SP_DEVINFO_DATA *out)
{
    (void)p;
    if (f & ~6u) { tt_set_last_error(ERROR_INVALID_FLAGS); return FALSE; }
    if (!id) { SetRef ref(h); if (!ref) return FALSE; tt_set_last_error(ERROR_CLASS_MISMATCH); return FALSE; }
    std::string is;
    if (!safe_probe_opt_wstr(id, is)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return open_devinfo(h, is, f, out);
}
static WINAPI BOOL tt_SetupDiOpenDeviceInfoA(HANDLE h, const char *id, HWND p, DWORD f, SP_DEVINFO_DATA *out)
{
    (void)p;
    if (!id) { SetRef ref(h); if (!ref) return FALSE; tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    std::string is;
    if (!safe_probe_opt_astr(id, is)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return open_devinfo(h, is, f, out);
}
static BOOL open_iface(HANDLE h, const std::string &path, DWORD flags, SP_DEVICE_INTERFACE_DATA *out)
{
    DWORD out_cb = 0;
    if (out) {
        if (!tt_mem_writable(out, sizeof *out)) {
            SetRef ref(h);
            if (!ref) return FALSE;
            tt_set_last_error(ERROR_INVALID_USER_BUFFER);
            return FALSE;
        }
        memcpy(&out_cb, out, 4);
    }
    IfaceRef ir;
    {
        SetRef ref(h);
        if (!ref) return FALSE;
        if (out && out_cb != sizeof *out) { tt_set_last_error(ERROR_INVALID_USER_BUFFER); return FALSE; }
        if (!find_iface_ex(path.c_str(), true, ir)) { tt_set_last_error(ERROR_NO_SUCH_DEVICE_INTERFACE); return FALSE; }
        if (flags & 1u /* DIODI_NO_ADD */) {
            bool in_nodes = std::find(ref->nodes.begin(), ref->nodes.end(), ir.ni) != ref->nodes.end();
            bool in_ifaces = std::find(ref->set_ifaces.begin(), ref->set_ifaces.end(), ir.token) != ref->set_ifaces.end();
            bool deleted = std::find(ref->deleted_ifaces.begin(), ref->deleted_ifaces.end(), ir.token) != ref->deleted_ifaces.end();
            if (!in_nodes || !in_ifaces || deleted) {
                tt_set_last_error(ERROR_NO_SUCH_DEVICE_INTERFACE);
                return FALSE;
            }
        } else {
            add_to_set(ref.get(), ir.ni);
            ref->has_ifaces = true;
            if (std::find(ref->set_ifaces.begin(), ref->set_ifaces.end(), ir.token) == ref->set_ifaces.end())
                ref->set_ifaces.push_back(ir.token);
            ref->deleted_ifaces.erase(std::remove(ref->deleted_ifaces.begin(), ref->deleted_ifaces.end(), ir.token), ref->deleted_ifaces.end());
        }
    }
    if (out) {
        SP_DEVICE_INTERFACE_DATA res{ sizeof res, ir.cls, ir.active ? 1u : 0u, ir.token };
        memcpy(out, &res, sizeof res);
    }
    return TRUE;
}
static WINAPI BOOL tt_SetupDiOpenDeviceInterfaceW(HANDLE h, const WCHAR *path, DWORD f, SP_DEVICE_INTERFACE_DATA *out)
{
    if (f & ~1u /* DIODI_NO_ADD */) { tt_set_last_error(ERROR_INVALID_FLAGS); return FALSE; }
    if (!path) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    std::string ps;
    if (!safe_probe_wstr(path, ps)) { tt_set_last_error(ERROR_INVALID_USER_BUFFER); return FALSE; }
    return open_iface(h, ps, f, out);
}
static WINAPI BOOL tt_SetupDiOpenDeviceInterfaceA(HANDLE h, const char *path, DWORD f, SP_DEVICE_INTERFACE_DATA *out)
{
    if (f & ~1u /* DIODI_NO_ADD */) { tt_set_last_error(ERROR_INVALID_FLAGS); return FALSE; }
    if (!path) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    std::string ps;
    if (!safe_probe_astr(path, ps)) { tt_set_last_error(ERROR_INVALID_USER_BUFFER); return FALSE; }
    return open_iface(h, ps, f, out);
}
static WINAPI BOOL tt_SetupDiGetDeviceInterfaceAlias(HANDLE h, SP_DEVICE_INTERFACE_DATA *ifd, const GUID *alias_class, SP_DEVICE_INTERFACE_DATA *alias)
{
    if (!h || h == INVALID_HANDLE_VALUE) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!ifd) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    DWORD acb = 0;
    bool alias_ok = alias && tt_mem_writable(alias, sizeof *alias);
    if (alias_ok) memcpy(&acb, alias, 4);
    bool cls_ok = alias_class && tt_mem_readable(alias_class, sizeof(GUID));
    GUID ac{};
    if (cls_ok) ac = load_guid(alias_class);
    IfaceRef ir, target;
    {
        SetRef ref(h);
        if (!ref) return FALSE;
        if (!iface_lookup(ref.get(), ifd, ir)) return FALSE;
        if (!cls_ok || !alias_ok || acb != sizeof *alias) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        if (!find_iface_alias(ir, ac, target)) { tt_set_last_error(ERROR_NO_SUCH_DEVICE_INTERFACE); return FALSE; }
        if (std::find(ref->deleted_ifaces.begin(), ref->deleted_ifaces.end(), target.token) != ref->deleted_ifaces.end()) {
            tt_set_last_error(ERROR_NO_SUCH_DEVICE_INTERFACE);
            return FALSE;
        }
    }
    SP_DEVICE_INTERFACE_DATA res{ sizeof res, target.cls, target.active ? 1u : 0u, target.token };
    memcpy(alias, &res, sizeof res);
    return TRUE;
}
/* the device's hardware key (DIREG_DEV: Enum\<id>\Device Parameters) or driver key (DIREG_DRV) */
static WINAPI HANDLE tt_SetupDiOpenDevRegKey(HANDLE h, SP_DEVINFO_DATA *dev, DWORD scope, DWORD profile, DWORD keytype, DWORD access)
{
    (void)profile;
    int ni;
    {
        SetRef ref(h);
        if (!ref) return INVALID_HANDLE_VALUE;
        ni = devinfo_node(ref.get(), dev);
        if (ni < 0) return INVALID_HANDLE_VALUE;
    }
    if (scope != 1 /* DICS_FLAG_GLOBAL */ && scope != 2 /* DICS_FLAG_CONFIGSPECIFIC */) { tt_set_last_error(ERROR_INVALID_FLAGS); return INVALID_HANDLE_VALUE; }
    if (keytype != 1 && keytype != 2) { tt_set_last_error(ERROR_INVALID_FLAGS); return INVALID_HANDLE_VALUE; }
    std::string path = dev_key_subpath(ni, keytype);
    Node n = node_copy(ni);
    if (n.kind == K_CUSTOM && !n.registered) { tt_set_last_error(0xE0000208u /* ERROR_DEVINFO_NOT_REGISTERED */); return INVALID_HANDLE_VALUE; }
    HANDLE key = NULL, w = NULL;
    if (n.kind != K_CUSTOM) {
        /* the key as the system made it at enumeration (with the monitor's EDID, where Windows keeps it); then the
         * caller's open, checked (an unelevated program reads it but may not write it). Never run tt_reg_system for
         * caller-created K_CUSTOM devices so unelevated callers cannot bypass HKLM write permissions. */
        tt_reg_system reg_sys_;
        if (!reg_open_or_create(HKEY_LOCAL_MACHINE_, path, 0x20006 /* KEY_WRITE */, false, &w)) {
            if (keytype == 1 && n.kind == K_MONITOR && n.mon && n.mon->edid_ok) {
                static const WCHAR edid_name[] = { 'E', 'D', 'I', 'D', 0 };
                ((reg_set_t)DEVENUM_CACHED_BUILTIN("advapi32", "RegSetValueExW"))(w, edid_name, 0, 3 /* REG_BINARY */, n.mon->edid, (DWORD)n.mon->edid_len);
            }
            ((reg_close_t)DEVENUM_CACHED_BUILTIN("advapi32", "RegCloseKey"))(w);
        }
    }
    LONG r = reg_open_or_create(HKEY_LOCAL_MACHINE_, path, access ? access : 0x20019 /* KEY_READ */, true, &key);
    if (r) { tt_set_last_error(r == 2 ? ERROR_KEY_DOES_NOT_EXIST : (DWORD)r); return INVALID_HANDLE_VALUE; }
    if (!access) {
        ((reg_close_t)DEVENUM_CACHED_BUILTIN("advapi32", "RegCloseKey"))(key);
        tt_set_last_error(ERROR_INVALID_DATA);
        return INVALID_HANDLE_VALUE;
    }
    return key;
}
static WINAPI HANDLE tt_SetupDiCreateDevRegKeyW(HANDLE h, SP_DEVINFO_DATA *dev, DWORD scope, DWORD profile, DWORD keytype, HANDLE inf, const WCHAR *sect)
{
    (void)profile;
    int ni;
    {
        SetRef ref(h);
        if (!ref) return INVALID_HANDLE_VALUE;
        ni = devinfo_node(ref.get(), dev);
        if (ni < 0) return INVALID_HANDLE_VALUE;
    }
    if (scope != 1 && scope != 2) { tt_set_last_error(ERROR_INVALID_FLAGS); return INVALID_HANDLE_VALUE; }
    if (keytype != 1 && keytype != 2) { tt_set_last_error(ERROR_INVALID_FLAGS); return INVALID_HANDLE_VALUE; }
    Node nd = node_copy(ni);
    if (nd.kind == K_CUSTOM && !nd.registered) {
        tt_set_last_error(0xE0000208u /* ERROR_DEVINFO_NOT_REGISTERED */);
        return INVALID_HANDLE_VALUE;
    }
    HANDLE key = NULL;
    LONG r = reg_open_or_create(HKEY_LOCAL_MACHINE_, dev_key_subpath(ni, keytype), 0xF003F /* KEY_ALL_ACCESS */, false, &key);
    if (r) { tt_set_last_error((DWORD)r); return INVALID_HANDLE_VALUE; }
    if (keytype == 2) {
        Info info; node_info(nd, info);
        std::string drv = guid_str(info.cls) + fmt("\\%04d", class_ordinal(ni));
        tt::U16 wdrv(drv.c_str());
        if (wdrv.c_str())
            reg_write_val(HKEY_LOCAL_MACHINE_, "SYSTEM\\CurrentControlSet\\Enum\\" + nd.id, "Driver", 1 /* REG_SZ */, (const BYTE *)wdrv.c_str(), (DWORD)((tt_wcslen(wdrv) + 1) * sizeof(WCHAR)));
    }
    install_inf_reg_section(inf, sect, key);
    return key;
}
static WINAPI HANDLE tt_SetupDiCreateDevRegKeyA(HANDLE h, SP_DEVINFO_DATA *dev, DWORD scope, DWORD profile, DWORD keytype, HANDLE inf, const char *sect)
{
    WCHAR *ws = NULL;
    if (sect) {
        std::string ss;
        bool oom = false;
        if (!tt_peek_guest_astr(sect, ss, false, &oom)) { tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER); return INVALID_HANDLE_VALUE; }
        if (ss.size() > (size_t)INT_MAX) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return INVALID_HANDLE_VALUE; }
        ws = tt_acp2w(ss.data(), (int)ss.size());
        if (!ws) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return INVALID_HANDLE_VALUE; }
    }
    HANDLE k = tt_SetupDiCreateDevRegKeyW(h, dev, scope, profile, keytype, inf, ws);
    free(ws);
    return k;
}
static WINAPI BOOL tt_SetupDiDeleteDevRegKey(HANDLE h, SP_DEVINFO_DATA *dev, DWORD scope, DWORD profile, DWORD keytype)
{
    (void)profile;
    int ni;
    {
        SetRef ref(h);
        if (!ref) return FALSE;
        ni = devinfo_node(ref.get(), dev);
        if (ni < 0) return FALSE;
    }
    if (!scope || (scope & ~3u /* DICS_FLAG_GLOBAL | DICS_FLAG_CONFIGSPECIFIC */)) { tt_set_last_error(ERROR_INVALID_FLAGS); return FALSE; }
    if (keytype != 1 && keytype != 2 && keytype != 4 /* DIREG_BOTH */) { tt_set_last_error(ERROR_INVALID_FLAGS); return FALSE; }
    LONG r1 = 0, r2 = 0;
    if (keytype == 1 || keytype == 4) r1 = reg_delete_tree(HKEY_LOCAL_MACHINE_, dev_key_subpath(ni, 1));
    if (keytype == 2 || keytype == 4) {
        r2 = reg_delete_tree(HKEY_LOCAL_MACHINE_, dev_key_subpath(ni, 2));
        reg_delete_val(HKEY_LOCAL_MACHINE_, "SYSTEM\\CurrentControlSet\\Enum\\" + node_copy(ni).id, "Driver");
    }
    LONG r = 0;
    if (keytype == 1) r = r1;
    else if (keytype == 2) r = r2;
    else {
        if (r1 && r1 != 2) r = r1;
        else if (r2 && r2 != 2) r = r2;
        else if (r1 == 2 && r2 == 2) r = 2;
    }
    if (r) { tt_set_last_error(r == 2 ? ERROR_KEY_DOES_NOT_EXIST : (DWORD)r); return FALSE; }
    return TRUE;
}
static WINAPI HANDLE tt_SetupDiCreateDeviceInterfaceRegKeyW(HANDLE h, SP_DEVICE_INTERFACE_DATA *ifd, DWORD res, DWORD access, HANDLE inf, const WCHAR *sect)
{
    if (res) { tt_set_last_error(ERROR_INVALID_PARAMETER); return INVALID_HANDLE_VALUE; }
    IfaceRef ir;
    {
        SetRef ref(h);
        if (!ref) return INVALID_HANDLE_VALUE;
        if (!iface_lookup(ref.get(), ifd, ir)) return INVALID_HANDLE_VALUE;
    }
    HANDLE key = NULL;
    LONG r = reg_open_or_create(HKEY_LOCAL_MACHINE_, iface_reg_key_path(ir), access, false, &key);
    if (r) { tt_set_last_error((DWORD)r); return INVALID_HANDLE_VALUE; }
    install_inf_reg_section(inf, sect, key);
    return key;
}
static WINAPI HANDLE tt_SetupDiCreateDeviceInterfaceRegKeyA(HANDLE h, SP_DEVICE_INTERFACE_DATA *ifd, DWORD res, DWORD access, HANDLE inf, const char *sect)
{
    if (res) { tt_set_last_error(ERROR_INVALID_PARAMETER); return INVALID_HANDLE_VALUE; }
    WCHAR *ws = NULL;
    if (sect) {
        std::string ss;
        bool oom = false;
        if (!tt_peek_guest_astr(sect, ss, false, &oom)) { tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER); return INVALID_HANDLE_VALUE; }
        if (ss.size() > (size_t)INT_MAX) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return INVALID_HANDLE_VALUE; }
        ws = tt_acp2w(ss.data(), (int)ss.size());
        if (!ws) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return INVALID_HANDLE_VALUE; }
    }
    HANDLE k = tt_SetupDiCreateDeviceInterfaceRegKeyW(h, ifd, res, access, inf, ws);
    free(ws);
    return k;
}
static WINAPI HANDLE tt_SetupDiOpenDeviceInterfaceRegKey(HANDLE h, SP_DEVICE_INTERFACE_DATA *ifd, DWORD res, DWORD access)
{
    if (res) { tt_set_last_error(ERROR_INVALID_PARAMETER); return INVALID_HANDLE_VALUE; }
    IfaceRef ir;
    {
        SetRef ref(h);
        if (!ref) return INVALID_HANDLE_VALUE;
        if (!iface_lookup(ref.get(), ifd, ir)) return INVALID_HANDLE_VALUE;
    }
    HANDLE key = NULL;
    LONG r = reg_open_or_create(HKEY_LOCAL_MACHINE_, iface_reg_key_path(ir), access, true, &key);
    if (r) { tt_set_last_error(r == 2 ? ERROR_KEY_DOES_NOT_EXIST : (DWORD)r); return INVALID_HANDLE_VALUE; }
    return key;
}
static WINAPI BOOL tt_SetupDiDeleteDeviceInterfaceRegKey(HANDLE h, SP_DEVICE_INTERFACE_DATA *ifd, DWORD res)
{
    if (res) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    IfaceRef ir;
    {
        SetRef ref(h);
        if (!ref) return FALSE;
        if (!iface_lookup(ref.get(), ifd, ir)) return FALSE;
    }
    LONG r = reg_delete_tree(HKEY_LOCAL_MACHINE_, iface_reg_key_path(ir));
    if (r) { tt_set_last_error((DWORD)r); return FALSE; }
    return TRUE;
}
static HANDLE open_class_reg_key(const GUID *cls, DWORD access, DWORD flags, const std::string &machine)
{
    if (!is_local_machine(machine)) { tt_set_last_error(ERROR_INVALID_MACHINENAME); return INVALID_HANDLE_VALUE; }
    if (flags != 1 /* DIOCR_INSTALLER */ && flags != 2 /* DIOCR_INTERFACE */) { tt_set_last_error(ERROR_INVALID_FLAGS); return INVALID_HANDLE_VALUE; }
    bool iface = (flags == 2);
    if (cls && !tt_mem_readable(cls, sizeof(GUID))) { tt_set_last_error(ERROR_INVALID_DATA); return INVALID_HANDLE_VALUE; }
    GUID c{};
    std::string path = iface ? "SYSTEM\\CurrentControlSet\\Control\\DeviceClasses" : "SYSTEM\\CurrentControlSet\\Control\\Class";
    if (cls) { c = load_guid(cls); path += "\\" + guid_str(c); }
    HANDLE key = NULL;
    LONG r = reg_open_or_create(HKEY_LOCAL_MACHINE_, path, access, true, &key);
    if (r == 2 && (!cls || is_builtin_class(c, iface))) {
        seed_builtin_class_key(cls ? &c : nullptr, iface, path);
        r = reg_open_or_create(HKEY_LOCAL_MACHINE_, path, access, true, &key);
    }
    if (r) { tt_set_last_error(r == 2 ? ERROR_INVALID_CLASS : (DWORD)r); return INVALID_HANDLE_VALUE; }
    return key;
}
static WINAPI HANDLE tt_SetupDiOpenClassRegKeyExW(const GUID *c, DWORD a, DWORD f, const WCHAR *m, void *r)
{
    if (r) { tt_set_last_error(ERROR_INVALID_PARAMETER); return INVALID_HANDLE_VALUE; }
    std::string ms;
    if (!safe_probe_opt_wstr(m, ms)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return INVALID_HANDLE_VALUE; }
    return open_class_reg_key(c, a, f, ms);
}
static WINAPI HANDLE tt_SetupDiOpenClassRegKeyExA(const GUID *c, DWORD a, DWORD f, const char *m, void *r)
{
    if (r) { tt_set_last_error(ERROR_INVALID_PARAMETER); return INVALID_HANDLE_VALUE; }
    std::string ms;
    if (!safe_probe_opt_astr(m, ms)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return INVALID_HANDLE_VALUE; }
    return open_class_reg_key(c, a, f, ms);
}
static WINAPI HANDLE tt_SetupDiOpenClassRegKey(const GUID *c, DWORD a) { return open_class_reg_key(c, a, 1, ""); }

static BOOL poke_class_str(const std::string &val, void *out, DWORD need, bool wide, DWORD bad_err)
{
    if (wide) {
        std::vector<WCHAR> tmp;
        if (!tt::try_vec_grow(tmp, need)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        tmp.resize(need);
        put_w(val, tmp.data(), need);
        if (!tt_poke_copy(out, tmp.data(), (size_t)need * sizeof(WCHAR))) { tt_set_last_error(bad_err); return FALSE; }
    } else {
        std::vector<char> tmp;
        if (!tt::try_vec_grow(tmp, need)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        tmp.resize(need);
        put_a(val, tmp.data(), need);
        if (!tt_poke_copy(out, tmp.data(), (size_t)need)) { tt_set_last_error(bad_err); return FALSE; }
    }
    return TRUE;
}

static BOOL build_class_info_list(DWORD flags, GUID *list, DWORD cap, DWORD *req, const std::string *machine)
{
    (void)flags;
    if (machine && !is_local_machine(*machine)) { tt_set_last_error(ERROR_INVALID_MACHINENAME); return FALSE; }
    if (!req || !tt_mem_writable(req, sizeof(DWORD))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (cap && !list) { tt_set_last_error(ERROR_INVALID_USER_BUFFER); return FALSE; }
    DWORD n = (DWORD)(sizeof classes / sizeof classes[0]);
    if (!tt_poke(req, n)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (cap < n) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    for (DWORD i = 0; i < n; i++) {
        if (!tt_poke_copy(&list[i], &classes[i].guid, sizeof(GUID))) {
            tt_set_last_error(ERROR_INVALID_USER_BUFFER);
            return FALSE;
        }
    }
    tt_set_last_error(0);
    return TRUE;
}
static WINAPI BOOL tt_SetupDiBuildClassInfoListExW(DWORD f, GUID *l, DWORD c, DWORD *r, const WCHAR *m, void *res)
{
    if (res) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    std::string ms;
    if (!safe_probe_opt_wstr(m, ms)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return build_class_info_list(f, l, c, r, &ms);
}
static WINAPI BOOL tt_SetupDiBuildClassInfoListExA(DWORD f, GUID *l, DWORD c, DWORD *r, const char *m, void *res)
{
    if (res) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    std::string ms;
    if (!safe_probe_opt_astr(m, ms)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return build_class_info_list(f, l, c, r, &ms);
}
static WINAPI BOOL tt_SetupDiBuildClassInfoList(DWORD f, GUID *l, DWORD c, DWORD *r) { return build_class_info_list(f, l, c, r, nullptr); }

static BOOL class_guids_from_name(const std::string &name, GUID *out, DWORD size, DWORD *req, const std::string &machine)
{
    if (!is_local_machine(machine)) { tt_set_last_error(ERROR_INVALID_MACHINENAME); return FALSE; }
    if (!req || !tt_mem_writable(req, sizeof(DWORD))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (size && !out) { tt_set_last_error(ERROR_INVALID_USER_BUFFER); return FALSE; }
    auto gs = lookup_class_guids_by_name(name);
    DWORD n = (DWORD)gs.size();
    DWORD w = std::min(size, n);
    if (w && !tt_poke_copy(out, gs.data(), (size_t)w * sizeof(GUID))) {
        tt_set_last_error(ERROR_INVALID_USER_BUFFER);
        return FALSE;
    }
    if (!tt_poke_copy(req, &n, sizeof n)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (n > size) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    tt_set_last_error(0);
    return TRUE;
}
static WINAPI BOOL tt_SetupDiClassGuidsFromNameExW(const WCHAR *n, GUID *g, DWORD s, DWORD *r, const WCHAR *m, void *res)
{
    if (res || !n) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    std::string ns, ms;
    if (!safe_probe_wstr(n, ns) || !safe_probe_opt_wstr(m, ms)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return class_guids_from_name(ns, g, s, r, ms);
}
static WINAPI BOOL tt_SetupDiClassGuidsFromNameExA(const char *n, GUID *g, DWORD s, DWORD *r, const char *m, void *res)
{
    if (res || !n) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    std::string ns, ms;
    if (!safe_probe_astr(n, ns) || !safe_probe_opt_astr(m, ms)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return class_guids_from_name(ns, g, s, r, ms);
}
static WINAPI BOOL tt_SetupDiClassGuidsFromNameW(const WCHAR *n, GUID *g, DWORD s, DWORD *r) { return tt_SetupDiClassGuidsFromNameExW(n, g, s, r, NULL, NULL); }
static WINAPI BOOL tt_SetupDiClassGuidsFromNameA(const char *n, GUID *g, DWORD s, DWORD *r) { return tt_SetupDiClassGuidsFromNameExA(n, g, s, r, NULL, NULL); }

static BOOL class_str_from_guid(const GUID *g, void *out, DWORD size, DWORD *req, const std::string &machine, bool desc, bool wide)
{
    if (!is_local_machine(machine)) { tt_set_last_error(ERROR_INVALID_MACHINENAME); return FALSE; }
    if (!g) { tt_set_last_error(ERROR_INVALID_USER_BUFFER); return FALSE; }
    GUID gg{};
    if (!tt_peek_copy(&gg, g, sizeof(GUID))) { tt_set_last_error(ERROR_INVALID_DATA); return FALSE; }
    if (!out && size) { tt_set_last_error(ERROR_INVALID_USER_BUFFER); return FALSE; }
    if (req && !tt_mem_writable(req, sizeof(DWORD))) { tt_set_last_error(ERROR_INVALID_USER_BUFFER); return FALSE; }
    std::string val;
    if (lookup_class_name(gg, desc, val)) {
        DWORD need = wide ? put_w(val, NULL, 0) : put_a(val, NULL, 0);
        if (req && !tt_poke_copy(req, &need, sizeof need)) { tt_set_last_error(ERROR_INVALID_USER_BUFFER); return FALSE; }
        if (!out || size < need) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
        if (!poke_class_str(val, out, need, wide, ERROR_INVALID_USER_BUFFER)) return FALSE;
        tt_set_last_error(0);
        return TRUE;
    }
    tt_set_last_error(ERROR_INVALID_CLASS);
    return FALSE;
}
static WINAPI BOOL tt_SetupDiClassNameFromGuidExW(const GUID *g, WCHAR *n, DWORD s, DWORD *r, const WCHAR *m, void *res)
{
    if (res) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    std::string ms;
    if (!safe_probe_opt_wstr(m, ms)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return class_str_from_guid(g, n, s, r, ms, false, true);
}
static WINAPI BOOL tt_SetupDiClassNameFromGuidExA(const GUID *g, char *n, DWORD s, DWORD *r, const char *m, void *res)
{
    if (res) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    std::string ms;
    if (!safe_probe_opt_astr(m, ms)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return class_str_from_guid(g, n, s, r, ms, false, false);
}
static WINAPI BOOL tt_SetupDiClassNameFromGuidW(const GUID *g, WCHAR *n, DWORD s, DWORD *r) { return class_str_from_guid(g, n, s, r, "", false, true); }
static WINAPI BOOL tt_SetupDiClassNameFromGuidA(const GUID *g, char *n, DWORD s, DWORD *r) { return class_str_from_guid(g, n, s, r, "", false, false); }
static WINAPI BOOL tt_SetupDiGetClassDescriptionExW(const GUID *g, WCHAR *d, DWORD s, DWORD *r, const WCHAR *m, void *res)
{
    if (res) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    std::string ms;
    if (!safe_probe_opt_wstr(m, ms)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return class_str_from_guid(g, d, s, r, ms, true, true);
}
static WINAPI BOOL tt_SetupDiGetClassDescriptionExA(const GUID *g, char *d, DWORD s, DWORD *r, const char *m, void *res)
{
    if (res) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    std::string ms;
    if (!safe_probe_opt_astr(m, ms)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return class_str_from_guid(g, d, s, r, ms, true, false);
}
static WINAPI BOOL tt_SetupDiGetClassDescriptionW(const GUID *g, WCHAR *d, DWORD s, DWORD *r) { return class_str_from_guid(g, d, s, r, "", true, true); }
static WINAPI BOOL tt_SetupDiGetClassDescriptionA(const GUID *g, char *d, DWORD s, DWORD *r) { return class_str_from_guid(g, d, s, r, "", true, false); }

/* ---- INF class inspection & installation ---- */
struct INFCONTEXT_ { void *Inf, *CurrentInf; UINT Section, Line; };
static bool read_inf_version_field(HANDLE hinf, const WCHAR *key, std::string &out)
{
    typedef BOOL (WINAPI *ffl_t)(HANDLE, const WCHAR *, const WCHAR *, INFCONTEXT_ *);
    typedef BOOL (WINAPI *gsf_t)(INFCONTEXT_ *, DWORD, WCHAR *, DWORD, DWORD *);
    auto ffl = (ffl_t)DEVENUM_CACHED_BUILTIN("setupapi", "SetupFindFirstLineW");
    auto gsf = (gsf_t)DEVENUM_CACHED_BUILTIN("setupapi", "SetupGetStringFieldW");
    if (!ffl || !gsf) return false;
    static const WCHAR sect_ver[] = { 'V','e','r','s','i','o','n',0 };
    INFCONTEXT_ ctx{};
    if (!ffl(hinf, sect_ver, key, &ctx)) return false;
    DWORD need = 0;
    if (!gsf(&ctx, 1, NULL, 0, &need) || need == 0) return false;
    std::vector<WCHAR> buf(need);
    if (!gsf(&ctx, 1, buf.data(), need, NULL)) return false;
    out = w2s(buf.data());
    return true;
}
static bool read_inf_class_info(const WCHAR *inf_path, HANDLE *out_hinf, GUID &out_guid, std::string &out_cls, bool &has_guid)
{
    typedef HANDLE (WINAPI *oif_t)(const WCHAR *, const WCHAR *, UINT, UINT *);
    typedef void (WINAPI *cif_t)(HANDLE);
    typedef LONG (WINAPI *glc_t)(HANDLE, const WCHAR *);
    auto oif = (oif_t)DEVENUM_CACHED_BUILTIN("setupapi", "SetupOpenInfFileW");
    auto cif = (cif_t)DEVENUM_CACHED_BUILTIN("setupapi", "SetupCloseInfFile");
    auto glc = (glc_t)DEVENUM_CACHED_BUILTIN("setupapi", "SetupGetLineCountW");
    if (!oif || !cif || !glc) { tt_set_last_error(ERROR_INVALID_DATA); return false; }
    HANDLE hinf = oif(inf_path, NULL, 3 /* INF_STYLE_OLDNT | INF_STYLE_WIN4 */, NULL);
    if (hinf == INVALID_HANDLE_VALUE) {
        DWORD err = tt_get_last_error();
        if ((err & 0xFFFF0000u) == 0xE0000000u) tt_set_last_error(ERROR_INVALID_DATA);
        return false;
    }
    static const WCHAR sect_ver[] = { 'V','e','r','s','i','o','n',0 };
    static const WCHAR k_cls[] = { 'C','l','a','s','s',0 };
    static const WCHAR k_guid[] = { 'C','l','a','s','s','G','U','I','D',0 };
    if (glc(hinf, sect_ver) < 0) {
        cif(hinf);
        tt_set_last_error(ERROR_INVALID_DATA);
        return false;
    }
    std::string guid_s, cls_s;
    bool got_guid = read_inf_version_field(hinf, k_guid, guid_s);
    bool got_cls = read_inf_version_field(hinf, k_cls, cls_s);
    if (!got_guid && !got_cls) {
        cif(hinf);
        tt_set_last_error(ERROR_INVALID_DATA);
        return false;
    }
    GUID g{};
    has_guid = false;
    if (got_guid) {
        if (!parse_guid(guid_s, g)) {
            cif(hinf);
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return false;
        }
        has_guid = true;
    }
    if (!got_cls && has_guid) lookup_class_name(g, false, cls_s);
    if (!has_guid && got_cls) {
        auto gs = lookup_class_guids_by_name(cls_s);
        if (!gs.empty()) { g = gs[0]; has_guid = true; }
    }
    out_guid = g;
    out_cls = std::move(cls_s);
    if (out_hinf) *out_hinf = hinf;
    else cif(hinf);
    return true;
}
static BOOL get_inf_class_common(const WCHAR *inf_name, GUID *cls_guid, void *cls_name, DWORD cls_size, DWORD *req, bool wide)
{
    std::u16string inf_s;
    bool oom = false;
    if (!inf_name || !tt_peek_guest_wstr(inf_name, inf_s, false, &oom) ||
        (cls_guid && !tt_mem_writable(cls_guid, sizeof(GUID))) ||
        (req && !tt_mem_writable(req, sizeof(DWORD)))) {
        tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (inf_s.empty()) { tt_set_last_error(ERROR_FILE_NOT_FOUND); return FALSE; }
    GUID g{};
    std::string name;
    bool has_guid = false;
    if (!read_inf_class_info((const WCHAR *)inf_s.c_str(), nullptr, g, name, has_guid)) return FALSE;
    if (!cls_guid || (!cls_name && cls_size)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!tt_poke_copy(cls_guid, &g, sizeof g)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    DWORD need = wide ? put_w(name, NULL, 0) : put_a(name, NULL, 0);
    if (req && !tt_poke_copy(req, &need, sizeof need)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!cls_name || cls_size < need) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    return poke_class_str(name, cls_name, need, wide, ERROR_INVALID_PARAMETER);
}
static WINAPI BOOL tt_SetupDiGetINFClassW(const WCHAR *inf, GUID *g, WCHAR *n, DWORD s, DWORD *r)
{ return get_inf_class_common(inf, g, n, s, r, true); }
static WINAPI BOOL tt_SetupDiGetINFClassA(const char *inf, GUID *g, char *n, DWORD s, DWORD *r)
{
    std::string is;
    bool oom = false;
    if (!inf || !tt_peek_guest_astr(inf, is, false, &oom) || (g && !tt_mem_writable(g, sizeof(GUID)))) {
        tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (is.empty()) { tt_set_last_error(ERROR_FILE_NOT_FOUND); return FALSE; }
    if (is.size() > (size_t)INT_MAX) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    WCHAR *wi = tt_acp2w(is.data(), (int)is.size());
    if (!wi) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    BOOL ok = get_inf_class_common(wi, g, n, s, r, false);
    free(wi);
    return ok;
}
/* DI_NOVCP | DI_NOBROWSE | DI_FORCECOPY | DI_QUIETINSTALL | DI_NOFILECOPY; 40h and 80h: whether Windows refuses them is not recorded */
constexpr DWORD DI_INSTALLCLASS_FLAGS = 0x038002C8;
static WINAPI BOOL tt_SetupDiInstallClassW(HWND hwnd, const WCHAR *inf, DWORD flags, HANDLE queue)
{
    if (flags & ~DI_INSTALLCLASS_FLAGS) {
        tt_set_last_error(ERROR_INVALID_FLAGS);
        return FALSE;
    }
    if (!inf) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    size_t ilen = 0;
    if (!tt_safe_cwcsnlen(inf, (size_t)INT_MAX, &ilen)) { tt_set_last_error(ERROR_INVALID_USER_BUFFER); return FALSE; }
    if (ilen == 0) { tt_set_last_error(ERROR_FILE_NOT_FOUND); return FALSE; }
    bool novcp = (flags & 0x00000008u /* DI_NOVCP */) != 0;
    if (novcp ? (!queue || queue == INVALID_HANDLE_VALUE) : (queue != NULL)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    HANDLE hinf = INVALID_HANDLE_VALUE;
    GUID g{};
    std::string cls_name;
    bool has_guid = false;
    if (!read_inf_class_info(inf, &hinf, g, cls_name, has_guid)) return FALSE;
    typedef void (WINAPI *cif_t)(HANDLE);
    auto cif = (cif_t)DEVENUM_CACHED_BUILTIN("setupapi", "SetupCloseInfFile");
    if (!has_guid) {
        if (cif) cif(hinf);
        tt_set_last_error(ERROR_INVALID_DATA);
        return FALSE;
    }
    PendingInstallGuard guard_;
    HANDLE ckey = NULL;
    LONG r = reg_open_or_create(HKEY_LOCAL_MACHINE_, class_reg_key_path(g, false), 0xF003F /* KEY_ALL_ACCESS */, false, &ckey);
    if (r) {
        if (cif) cif(hinf);
        tt_set_last_error((DWORD)r);
        return FALSE;
    }
    if (!cls_name.empty()) {
        DWORD need = put_w(cls_name, NULL, 0);
        std::vector<WCHAR> wv(need);
        put_w(cls_name, wv.data(), need);
        static const WCHAR v_cls[] = { 'C','l','a','s','s',0 };
        LONG sr = ((reg_set_t)DEVENUM_CACHED_BUILTIN("advapi32", "RegSetValueExW"))(ckey, v_cls, 0, 1 /* REG_SZ */, (const BYTE *)wv.data(), need * 2);
        if (sr) {
            ((reg_close_t)DEVENUM_CACHED_BUILTIN("advapi32", "RegCloseKey"))(ckey);
            if (cif) cif(hinf);
            tt_set_last_error((DWORD)sr);
            return FALSE;
        }
    }
    typedef BOOL (WINAPI *gast_t)(HANDLE, const WCHAR *, WCHAR *, DWORD, DWORD *, WCHAR **);
    typedef LONG (WINAPI *glc_t)(HANDLE, const WCHAR *);
    typedef BOOL (WINAPI *ifis_t)(HWND, HANDLE, const WCHAR *, UINT, HANDLE, const WCHAR *, UINT, void *, void *, HANDLE, void *);
    auto gast = (gast_t)DEVENUM_CACHED_BUILTIN("setupapi", "SetupDiGetActualSectionToInstallW");
    auto glc = (glc_t)DEVENUM_CACHED_BUILTIN("setupapi", "SetupGetLineCountW");
    auto ifis = (ifis_t)DEVENUM_CACHED_BUILTIN("setupapi", "SetupInstallFromInfSectionW");
    static const WCHAR base_sect[] = { 'C','l','a','s','s','I','n','s','t','a','l','l','3','2',0 };
    WCHAR actual[260]{};
    const WCHAR *sect = base_sect;
    if (gast && gast(hinf, base_sect, actual, 260, NULL, NULL) && actual[0]) sect = actual;
    BOOL ok = TRUE;
    if (glc && ifis && glc(hinf, sect) >= 0)
        ok = ifis(hwnd, hinf, sect, 4 /* SPINST_REGISTRY */, ckey, NULL, 0, NULL, NULL, NULL, NULL);
    DWORD saved_err = ok ? 0 : tt_get_last_error();
    ((reg_close_t)DEVENUM_CACHED_BUILTIN("advapi32", "RegCloseKey"))(ckey);
    if (cif) cif(hinf);
    if (!ok) tt_set_last_error(saved_err ? saved_err : ERROR_INVALID_DATA);
    return ok;
}
static WINAPI BOOL tt_SetupDiInstallClassA(HWND hwnd, const char *inf, DWORD flags, HANDLE queue)
{
    if (flags & ~DI_INSTALLCLASS_FLAGS) { tt_set_last_error(ERROR_INVALID_FLAGS); return FALSE; }
    if (!inf) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    std::string is;
    bool oom = false;
    if (!tt_peek_guest_astr(inf, is, false, &oom)) { tt_set_last_error(oom ? (DWORD)ERROR_NOT_ENOUGH_MEMORY : (DWORD)ERROR_INVALID_USER_BUFFER); return FALSE; }
    if (is.empty()) { tt_set_last_error(ERROR_FILE_NOT_FOUND); return FALSE; }
    if (is.size() > (size_t)INT_MAX) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    WCHAR *wi = tt_acp2w(is.data(), (int)is.size());
    if (!wi) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    BOOL ok = tt_SetupDiInstallClassW(hwnd, wi, flags, queue);
    free(wi);
    return ok;
}

/* ---- class image lists & icons ---- */
static int class_icon_index_of(const GUID *cls)
{
    if (!cls) return -1;
    GUID g = load_guid(cls);
    for (size_t i = 0; i < sizeof classes / sizeof classes[0]; i++)
        if (tt_guid_eq(classes[i].guid, g)) return (int)i + 1;
    return -1;
}
static HANDLE create_class_icon(int icon_idx, int sz)
{
    typedef HANDLE (WINAPI *ci_t)(HANDLE, int, int, BYTE, BYTE, const BYTE *, const BYTE *);
    auto ci = (ci_t)DEVENUM_CACHED_BUILTIN("user32", "CreateIcon");
    if (!ci || sz <= 0) return NULL;
    static const uint32_t palette[] = {
        0xFF808080u, /* 0: unknown */
        0xFF2B6CB0u, /* 1: HIDClass */
        0xFF2F855Au, /* 2: USB */
        0xFF4A5568u, /* 3: Keyboard */
        0xFF718096u, /* 4: Mouse */
        0xFF3182CEu, /* 5: System */
        0xFF38A169u, /* 6: Monitor */
        0xFF805AD5u, /* 7: Display */
        0xFF38B2ACu, /* 8: XnaComposite */
    };
    uint32_t col = palette[(icon_idx >= 0 && (size_t)icon_idx < sizeof palette / sizeof palette[0]) ? (size_t)icon_idx : 0u];
    size_t astride = (((size_t)sz + 15) / 16) * 2;
    std::vector<BYTE> and_bits(astride * (size_t)sz, 0);
    std::vector<uint32_t> xor_bits((size_t)sz * (size_t)sz, 0);
    for (int y = 0; y < sz; y++) {
        for (int x = 0; x < sz; x++) {
            bool border = (x == 0 || y == 0 || x == sz - 1 || y == sz - 1);
            if (border) {
                and_bits[astride * (size_t)y + (size_t)(x / 8)] |= (BYTE)(1u << (7 - (x % 8)));
                xor_bits[(size_t)y * (size_t)sz + (size_t)x] = 0;
            } else {
                bool edge = (x == 1 || y == 1 || x == sz - 2 || y == sz - 2);
                xor_bits[(size_t)y * (size_t)sz + (size_t)x] = edge ? 0xFF202020u : col;
            }
        }
    }
    return ci(NULL, sz, sz, 1, 32, and_bits.data(), (const BYTE *)xor_bits.data());
}
static WINAPI BOOL tt_SetupDiGetClassBitmapIndex(const GUID *cls, INT *out)
{
    if (!out || !tt_mem_writable(out, sizeof(INT)) || (cls && !tt_mem_readable(cls, sizeof(GUID)))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    int idx = class_icon_index_of(cls);
    if (idx < 0) {
        *out = 0;
        tt_set_last_error(cls ? 0xE0000229u /* ERROR_NO_SUCH_CLASS_ICON */ : ERROR_NO_ASSOCIATED_CLASS);
        return FALSE;
    }
    *out = idx;
    return TRUE;
}
static WINAPI BOOL tt_SetupDiLoadClassIcon(const GUID *cls, HANDLE *large_icon, INT *mini_idx)
{
    if ((large_icon && !tt_mem_writable(large_icon, sizeof(HANDLE))) ||
        (mini_idx && !tt_mem_writable(mini_idx, sizeof(INT)))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    int idx = (cls && tt_mem_readable(cls, sizeof(GUID))) ? class_icon_index_of(cls) : 0;
    int effective = idx < 0 ? 0 : idx;
    if (large_icon) {
        HANDLE h = create_class_icon(effective, 32);
        if (!h) { tt_set_last_error(ERROR_CANT_LOAD_CLASS_ICON); return FALSE; }
        *large_icon = h;
    }
    if (mini_idx) *mini_idx = effective;
    tt_set_last_error(0);
    return TRUE;
}
static WINAPI INT tt_SetupDiDrawMiniIcon(HDC hdc, RECT rc, INT idx, DWORD flags)
{
    if (!hdc || (flags & ~7u /* DMI_MASK | DMI_BKCOLOR | DMI_USERECT */)) return 0;
    int64_t dw = (flags & 4u /* DMI_USERECT */) ? ((int64_t)rc.right - (int64_t)rc.left) : 16;
    int64_t dh = (flags & 4u /* DMI_USERECT */) ? ((int64_t)rc.bottom - (int64_t)rc.top) : 16;
    if (dw <= 0 || dh <= 0 || dw > INT32_MAX || dh > INT32_MAX) return 0;
    int w = (int)dw, h = (int)dh;
    HANDLE icon = create_class_icon(idx, 16);
    if (!icon) return 0;
    if (flags & 2u /* DMI_BKCOLOR */) {
        typedef DWORD (WINAPI *gbc_t)(HDC);
        typedef HANDLE (WINAPI *csb_t)(DWORD);
        typedef int (WINAPI *fr_t)(HDC, const RECT *, HANDLE);
        typedef BOOL (WINAPI *do_t)(HANDLE);
        auto gbc = (gbc_t)DEVENUM_CACHED_BUILTIN("gdi32", "GetBkColor");
        auto csb = (csb_t)DEVENUM_CACHED_BUILTIN("gdi32", "CreateSolidBrush");
        auto fr = (fr_t)DEVENUM_CACHED_BUILTIN("user32", "FillRect");
        auto del = (do_t)DEVENUM_CACHED_BUILTIN("gdi32", "DeleteObject");
        if (gbc && csb && fr && del) {
            HANDLE br = csb(gbc(hdc));
            if (br) {
                int r_right = (int)std::min<int64_t>((int64_t)rc.left + w, INT32_MAX);
                int r_bottom = (int)std::min<int64_t>((int64_t)rc.top + h, INT32_MAX);
                if (r_right > rc.left && r_bottom > rc.top) {
                    RECT r = { rc.left, rc.top, r_right, r_bottom };
                    fr(hdc, &r, br);
                }
                del(br);
            }
        }
    }
    typedef BOOL (WINAPI *die_t)(HDC, int, int, HANDLE, int, int, UINT, HANDLE, UINT);
    typedef BOOL (WINAPI *di_t)(HANDLE);
    auto die = (die_t)DEVENUM_CACHED_BUILTIN("user32", "DrawIconEx");
    auto di = (di_t)DEVENUM_CACHED_BUILTIN("user32", "DestroyIcon");
    BOOL ok = die ? die(hdc, rc.left, rc.top, icon, w, h, 0, NULL, (flags & 1u /* DMI_MASK */) ? 1u /* DI_MASK */ : 3u /* DI_NORMAL */) : FALSE;
    if (di) di(icon);
    return ok ? w : 0;
}
static WINAPI BOOL tt_SetupDiGetClassImageList(SP_CLASSIMAGELIST_DATA *data)
{
    if (!data || !tt_mem_writable(data, sizeof *data)) { tt_set_last_error(ERROR_INVALID_USER_BUFFER); return FALSE; }
    DWORD cb = 0; memcpy(&cb, data, 4);
    if (cb != sizeof *data) { tt_set_last_error(ERROR_INVALID_USER_BUFFER); return FALSE; }
    typedef HANDLE (WINAPI *ilc_t)(int, int, UINT, int, int);
    typedef int (WINAPI *ilai_t)(HANDLE, HANDLE);
    typedef BOOL (WINAPI *ild_t)(HANDLE);
    typedef BOOL (WINAPI *di_t)(HANDLE);
    auto ilc = (ilc_t)DEVENUM_CACHED_BUILTIN("comctl32", "ImageList_Create");
    auto ilai = (ilai_t)DEVENUM_CACHED_BUILTIN("comctl32", "ImageList_AddIcon");
    auto ild = (ild_t)DEVENUM_CACHED_BUILTIN("comctl32", "ImageList_Destroy");
    auto di = (di_t)DEVENUM_CACHED_BUILTIN("user32", "DestroyIcon");
    if (!ilc || !ilai || !ild || !di) { tt_set_last_error(ERROR_CANT_LOAD_CLASS_ICON); return FALSE; }
    int count = (int)(sizeof classes / sizeof classes[0]) + 1;
    HANDLE himl = ilc(16, 16, 0x21u /* ILC_MASK | ILC_COLOR32 */, count, 4);
    if (!himl) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    for (int i = 0; i < count; i++) {
        HANDLE ic = create_class_icon(i, 16);
        if (!ic || ilai(himl, ic) < 0) {
            if (ic) di(ic);
            ild(himl);
            tt_set_last_error(ERROR_CANT_LOAD_CLASS_ICON);
            return FALSE;
        }
        di(ic);
    }
    ClassImageList *cil = new (std::nothrow) ClassImageList{ CIL_MAGIC, himl, {} };
    if (!cil) { ild(himl); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    cil->guids.reserve(sizeof classes / sizeof classes[0]);
    for (auto &c : classes) cil->guids.push_back(c.guid);
    bool pushed = false;
    {
        tt::SysvScopedLock l(cil_lock);
        if (tt::try_vec_grow(class_imagelists, class_imagelists.size() + 1u)) {
            class_imagelists.push_back(cil);
            pushed = true;
        }
    }
    if (!pushed) {
        ild(himl);
        delete cil;
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    SP_CLASSIMAGELIST_DATA out{};
    out.cbSize = sizeof out;
    out.ImageList = himl;
    out.Reserved = (ULONG_PTR)cil;
    memcpy(data, &out, sizeof out);
    return TRUE;
}
static WINAPI BOOL tt_SetupDiDestroyClassImageList(SP_CLASSIMAGELIST_DATA *data)
{
    if (!data || !tt_mem_writable(data, sizeof *data)) { tt_set_last_error(ERROR_INVALID_USER_BUFFER); return FALSE; }
    SP_CLASSIMAGELIST_DATA copy;
    memcpy(&copy, data, sizeof copy);
    if (copy.cbSize != sizeof copy) { tt_set_last_error(ERROR_INVALID_USER_BUFFER); return FALSE; }
    ClassImageList *cil = nullptr;
    {
        tt::SysvScopedLock l(cil_lock);
        auto it = std::find_if(class_imagelists.begin(), class_imagelists.end(),
                               [&](ClassImageList *p) { return (ULONG_PTR)p == copy.Reserved && p->magic == CIL_MAGIC; });
        if (it == class_imagelists.end()) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        cil = *it;
        class_imagelists.erase(it);
    }
    typedef BOOL (WINAPI *ild_t)(HANDLE);
    auto ild = (ild_t)DEVENUM_CACHED_BUILTIN("comctl32", "ImageList_Destroy");
    if (ild && cil->himl) ild(cil->himl);
    tt::kill_magic(cil->magic);
    delete cil;
    copy.ImageList = NULL;
    copy.Reserved = 0;
    memcpy(data, &copy, sizeof copy);
    return TRUE;
}
static WINAPI BOOL tt_SetupDiGetClassImageIndex(SP_CLASSIMAGELIST_DATA *data, const GUID *cls, INT *out)
{
    if (!data) { tt_set_last_error(ERROR_INVALID_USER_BUFFER); return FALSE; }
    SP_CLASSIMAGELIST_DATA copy;
    if (!tt_peek_copy(&copy, data, sizeof copy)) { tt_set_last_error(ERROR_INVALID_USER_BUFFER); return FALSE; }
    if (copy.cbSize != sizeof copy) { tt_set_last_error(ERROR_INVALID_USER_BUFFER); return FALSE; }
    GUID g;
    if (!cls || !out || !tt_peek_copy(&g, cls, sizeof g) || !tt_mem_writable(out, sizeof(INT))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    INT idx = 0;
    bool valid = false, found = false;
    {
        tt::SysvScopedLock l(cil_lock);
        auto it = std::find_if(class_imagelists.begin(), class_imagelists.end(),
                               [&](ClassImageList *p) { return (ULONG_PTR)p == copy.Reserved && p->magic == CIL_MAGIC; });
        if (it != class_imagelists.end()) {
            valid = true;
            const ClassImageList *cil = *it;
            for (size_t i = 0; i < cil->guids.size(); i++) {
                if (tt_guid_eq(cil->guids[i], g)) {
                    idx = (INT)i + 1;
                    found = true;
                    break;
                }
            }
        }
    }
    if (!valid) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!tt_poke_copy(out, &idx, sizeof idx)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!found) { tt_set_last_error(ERROR_INVALID_CLASS); return FALSE; }
    return TRUE;
}

/* ---- install params & driver lists ---- */
static const InstallParams *g_empty_install_params = nullptr;
static WINAPI __attribute__((noinline, cold)) const InstallParams *empty_install_params_init_slow()
{
    alignas(InstallParams) static unsigned char buf[sizeof(InstallParams)];
    static const InstallParams *s = new (buf) InstallParams{};
    __atomic_store_n(&g_empty_install_params, s, __ATOMIC_RELEASE);
    return s;
}
static const InstallParams *find_install_params(const DevSet *s, SP_DEVINFO_DATA *dev)
{
    if (!dev) return &s->set_params;
    int ni = devinfo_node(s, dev);
    if (ni < 0) return nullptr;
    auto it = s->dev_params.find(ni);
    if (it != s->dev_params.end()) return &it->second;
    const InstallParams *e = __atomic_load_n(&g_empty_install_params, __ATOMIC_ACQUIRE);
    return __builtin_expect(e != nullptr, 1) ? e : empty_install_params_init_slow();
}
static InstallParams *get_install_params_slot(DevSet *s, SP_DEVINFO_DATA *dev)
{
    if (!dev) return &s->set_params;
    int ni = devinfo_node(s, dev);
    return ni < 0 ? nullptr : &s->dev_params[ni];
}
static WINAPI BOOL tt_SetupDiGetDeviceInstallParamsW(HANDLE h, SP_DEVINFO_DATA *dev, SP_DEVINSTALL_PARAMS_W *out)
{
    if (!out || !tt_mem_writable(out, sizeof *out)) {
        SetRef ref(h);
        if (!ref) return FALSE;
        tt_set_last_error(ERROR_INVALID_USER_BUFFER);
        return FALSE;
    }
    DWORD cb = 0; memcpy(&cb, out, 4);
    InstallParams ip_copy{};
    {
        SetRef ref(h);
        if (!ref) return FALSE;
        if (cb != sizeof *out) { tt_set_last_error(ERROR_INVALID_USER_BUFFER); return FALSE; }
        const InstallParams *ip = find_install_params(ref.get(), dev);
        if (!ip) return FALSE;
        ip_copy = *ip;
    }
    SP_DEVINSTALL_PARAMS_W p{};
    p.cbSize = sizeof p; p.Flags = ip_copy.Flags; p.FlagsEx = ip_copy.FlagsEx; p.hwndParent = ip_copy.hwndParent;
    p.InstallMsgHandler = ip_copy.InstallMsgHandler; p.InstallMsgHandlerContext = ip_copy.InstallMsgHandlerContext;
    p.FileQueue = ip_copy.FileQueue; p.ClassInstallReserved = ip_copy.ClassInstallReserved; p.Reserved = ip_copy.Reserved;
    WCHAR dp[260]{};
    copy_trunc_w(ip_copy.DriverPath, dp, 260);
    memcpy(p.DriverPath, dp, sizeof dp);
    memcpy(out, &p, sizeof p);
    return TRUE;
}
static WINAPI BOOL tt_SetupDiGetDeviceInstallParamsA(HANDLE h, SP_DEVINFO_DATA *dev, SP_DEVINSTALL_PARAMS_A *out)
{
    if (!out || !tt_mem_writable(out, sizeof *out)) {
        SetRef ref(h);
        if (!ref) return FALSE;
        tt_set_last_error(ERROR_INVALID_USER_BUFFER);
        return FALSE;
    }
    DWORD cb = 0; memcpy(&cb, out, 4);
    InstallParams ip_copy{};
    {
        SetRef ref(h);
        if (!ref) return FALSE;
        if (cb != sizeof *out) { tt_set_last_error(ERROR_INVALID_USER_BUFFER); return FALSE; }
        const InstallParams *ip = find_install_params(ref.get(), dev);
        if (!ip) return FALSE;
        ip_copy = *ip;
    }
    SP_DEVINSTALL_PARAMS_A p{};
    p.cbSize = sizeof p; p.Flags = ip_copy.Flags; p.FlagsEx = ip_copy.FlagsEx; p.hwndParent = ip_copy.hwndParent;
    p.InstallMsgHandler = ip_copy.InstallMsgHandler; p.InstallMsgHandlerContext = ip_copy.InstallMsgHandlerContext;
    p.FileQueue = ip_copy.FileQueue; p.ClassInstallReserved = ip_copy.ClassInstallReserved; p.Reserved = ip_copy.Reserved;
    char dp[260]{};
    copy_trunc_a(ip_copy.DriverPath, dp, 260);
    memcpy(p.DriverPath, dp, sizeof dp);
    memcpy(out, &p, sizeof p);
    return TRUE;
}
static WINAPI BOOL tt_SetupDiSetDeviceInstallParamsW(HANDLE h, SP_DEVINFO_DATA *dev, const SP_DEVINSTALL_PARAMS_W *in)
{
    if (!in || !tt_mem_readable(in, 4)) {
        SetRef ref(h);
        if (!ref) return FALSE;
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    DWORD cb = 0; memcpy(&cb, in, 4);
    if (cb != sizeof *in || !tt_mem_readable(in, sizeof *in)) {
        SetRef ref(h);
        if (!ref) return FALSE;
        tt_set_last_error(ERROR_INVALID_USER_BUFFER);
        return FALSE;
    }
    SP_DEVINSTALL_PARAMS_W p; memcpy(&p, in, sizeof p);
    WCHAR dp[261]{}; memcpy(dp, p.DriverPath, sizeof p.DriverPath);
    std::string drv_path = w2s(dp);
    SetRef ref(h);
    if (!ref) return FALSE;
    InstallParams *ip = get_install_params_slot(ref.get(), dev);
    if (!ip) return FALSE;
    ip->Flags = p.Flags; ip->FlagsEx = p.FlagsEx; ip->hwndParent = p.hwndParent;
    ip->InstallMsgHandler = p.InstallMsgHandler; ip->InstallMsgHandlerContext = p.InstallMsgHandlerContext;
    ip->FileQueue = p.FileQueue; ip->ClassInstallReserved = p.ClassInstallReserved; ip->Reserved = p.Reserved;
    ip->msg_handler_ansi = false;
    ip->DriverPath = std::move(drv_path);
    return TRUE;
}
static WINAPI BOOL tt_SetupDiSetDeviceInstallParamsA(HANDLE h, SP_DEVINFO_DATA *dev, const SP_DEVINSTALL_PARAMS_A *in)
{
    if (!in || !tt_mem_readable(in, 4)) {
        SetRef ref(h);
        if (!ref) return FALSE;
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    DWORD cb = 0; memcpy(&cb, in, 4);
    if (cb != sizeof *in || !tt_mem_readable(in, sizeof *in)) {
        SetRef ref(h);
        if (!ref) return FALSE;
        tt_set_last_error(ERROR_INVALID_USER_BUFFER);
        return FALSE;
    }
    SP_DEVINSTALL_PARAMS_A p; memcpy(&p, in, sizeof p);
    char dp[261]{}; memcpy(dp, p.DriverPath, sizeof p.DriverPath);
    std::string drv_path = a2s(dp);
    SetRef ref(h);
    if (!ref) return FALSE;
    InstallParams *ip = get_install_params_slot(ref.get(), dev);
    if (!ip) return FALSE;
    ip->Flags = p.Flags; ip->FlagsEx = p.FlagsEx; ip->hwndParent = p.hwndParent;
    ip->InstallMsgHandler = p.InstallMsgHandler; ip->InstallMsgHandlerContext = p.InstallMsgHandlerContext;
    ip->FileQueue = p.FileQueue; ip->ClassInstallReserved = p.ClassInstallReserved; ip->Reserved = p.Reserved;
    ip->msg_handler_ansi = true;
    ip->DriverPath = std::move(drv_path);
    return TRUE;
}
static bool find_cls_params(const DevSet *s, SP_DEVINFO_DATA *dev, const std::vector<uint8_t> **out)
{
    if (!dev) { *out = &s->set_cls_params; return true; }
    int ni = devinfo_node(s, dev);
    if (ni < 0) return false;
    auto it = s->dev_cls_params.find(ni);
    *out = it == s->dev_cls_params.end() ? nullptr : &it->second;
    return true;
}
static WINAPI BOOL tt_SetupDiGetClassInstallParamsW(HANDLE h, SP_DEVINFO_DATA *dev, SP_CLASSINSTALL_HEADER *out, DWORD size, DWORD *req)
{
    DWORD out_cb = 0;
    bool out_hdr_ok = !out || (size >= sizeof(SP_CLASSINSTALL_HEADER) && tt_mem_readable(out, 4));
    if (out && out_hdr_ok) memcpy(&out_cb, out, 4);
    bool req_ok = !req || tt_mem_writable(req, sizeof *req);
    std::vector<uint8_t> copy;
    {
        SetRef ref(h);
        if (!ref) return FALSE;
        const std::vector<uint8_t> *slot = nullptr;
        if (!find_cls_params(ref.get(), dev, &slot)) return FALSE;
        if (!slot || slot->empty()) { tt_set_last_error(ERROR_NO_CLASSINSTALL_PARAMS); return FALSE; }
        if (!out && size) { tt_set_last_error(ERROR_INVALID_USER_BUFFER); return FALSE; }
        if (out && (!out_hdr_ok || out_cb != sizeof(SP_CLASSINSTALL_HEADER))) { tt_set_last_error(ERROR_INVALID_USER_BUFFER); return FALSE; }
        if (!req_ok) { tt_set_last_error(ERROR_INVALID_USER_BUFFER); return FALSE; }
        copy = *slot;
    }
    if (req) *req = (DWORD)copy.size();
    if (!out || size < copy.size()) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    if (!tt_mem_writable(out, copy.size())) { tt_set_last_error(ERROR_INVALID_USER_BUFFER); return FALSE; }
    memcpy(out, copy.data(), copy.size());
    return TRUE;
}
static WINAPI BOOL tt_SetupDiGetClassInstallParamsA(HANDLE h, SP_DEVINFO_DATA *dev, SP_CLASSINSTALL_HEADER *out, DWORD size, DWORD *req)
{ return tt_SetupDiGetClassInstallParamsW(h, dev, out, size, req); }
static WINAPI BOOL tt_SetupDiSetClassInstallParamsW(HANDLE h, SP_DEVINFO_DATA *dev, const SP_CLASSINSTALL_HEADER *in, DWORD size)
{
    if ((!in && size) || (in && size < sizeof(SP_CLASSINSTALL_HEADER))) {
        SetRef ref(h);
        if (!ref) return FALSE;
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    std::vector<uint8_t> snap;
    if (in) {
        DWORD cb = 0;
        if (!tt_mem_readable(in, size) || !tt_peek_copy(&cb, in, 4) || cb != sizeof(SP_CLASSINSTALL_HEADER)) {
            SetRef ref(h);
            if (!ref) return FALSE;
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        if (!tt::try_vec_grow(snap, size)) {
            SetRef ref(h);
            if (!ref) return FALSE;
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        snap.resize(size);
        if (!tt_peek_copy(snap.data(), in, size)) {
            SetRef ref(h);
            if (!ref) return FALSE;
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        memcpy(&cb, snap.data(), 4);
        if (cb != sizeof(SP_CLASSINSTALL_HEADER)) {
            SetRef ref(h);
            if (!ref) return FALSE;
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
    }
    SetRef ref(h);
    if (!ref) return FALSE;
    int ni = -1;
    if (dev && (ni = devinfo_node(ref.get(), dev)) < 0) return FALSE;
    std::vector<uint8_t> *slot = dev ? &ref->dev_cls_params[ni] : &ref->set_cls_params;
    constexpr DWORD DI_CLASSINSTALLPARAMS_ = 0x00100000u;
    if (!in && !size) {
        slot->clear();
        if (!dev) ref->set_params.Flags &= ~DI_CLASSINSTALLPARAMS_;
        else if (auto it = ref->dev_params.find(ni); it != ref->dev_params.end()) it->second.Flags &= ~DI_CLASSINSTALLPARAMS_;
        return TRUE;
    }
    *slot = std::move(snap);
    InstallParams &ip = dev ? ref->dev_params[ni] : ref->set_params;
    ip.Flags |= DI_CLASSINSTALLPARAMS_;
    return TRUE;
}
static WINAPI BOOL tt_SetupDiSetClassInstallParamsA(HANDLE h, SP_DEVINFO_DATA *dev, const SP_CLASSINSTALL_HEADER *in, DWORD size)
{ return tt_SetupDiSetClassInstallParamsW(h, dev, in, size); }

static const DriverState *g_empty_driver_state = nullptr;
static WINAPI __attribute__((noinline, cold)) const DriverState *empty_driver_state_init_slow()
{
    alignas(DriverState) static unsigned char buf[sizeof(DriverState)];
    static const DriverState *s = new (buf) DriverState{};
    __atomic_store_n(&g_empty_driver_state, s, __ATOMIC_RELEASE);
    return s;
}
static const DriverState *find_driver_state(const DevSet *s, SP_DEVINFO_DATA *dev)
{
    if (!dev) return &s->set_drivers;
    int ni = devinfo_node(s, dev);
    if (ni < 0) return nullptr;
    auto it = s->dev_drivers.find(ni);
    if (it != s->dev_drivers.end()) return &it->second;
    const DriverState *e = __atomic_load_n(&g_empty_driver_state, __ATOMIC_ACQUIRE);
    return __builtin_expect(e != nullptr, 1) ? e : empty_driver_state_init_slow();
}
static DriverState *get_driver_state(DevSet *s, SP_DEVINFO_DATA *dev)
{
    if (!dev) return &s->set_drivers;
    int ni = devinfo_node(s, dev);
    return ni < 0 ? nullptr : &s->dev_drivers[ni];
}
static void fill_drvinfo(const DriverEntry &e, size_t idx, void *out, DWORD cb, bool wide)
{
    if (wide) {
        SP_DRVINFO_DATA_V2_W v{};
        v.cbSize = cb; v.DriverType = e.type; v.Reserved = (ULONG_PTR)idx + 1;
        WCHAR d[256]{}, m[256]{}, p[256]{};
        copy_trunc_w(e.desc, d, 256);
        copy_trunc_w(e.mfg, m, 256);
        copy_trunc_w(e.provider, p, 256);
        memcpy(v.Description, d, sizeof d); memcpy(v.MfgName, m, sizeof m); memcpy(v.ProviderName, p, sizeof p);
        v.DriverDate = e.date; v.DriverVersion = e.version;
        memcpy(out, &v, cb);
    } else {
        SP_DRVINFO_DATA_V2_A v{};
        v.cbSize = cb; v.DriverType = e.type; v.Reserved = (ULONG_PTR)idx + 1;
        char d[256]{}, m[256]{}, p[256]{};
        copy_trunc_a(e.desc, d, 256);
        copy_trunc_a(e.mfg, m, 256);
        copy_trunc_a(e.provider, p, 256);
        memcpy(v.Description, d, sizeof d); memcpy(v.MfgName, m, sizeof m); memcpy(v.ProviderName, p, sizeof p);
        v.DriverDate = e.date; v.DriverVersion = e.version;
        memcpy(out, &v, cb);
    }
}
static bool valid_drvinfo_cb(DWORD cb, bool wide)
{
    return wide ? (cb == sizeof(SP_DRVINFO_DATA_V1_W) || cb == sizeof(SP_DRVINFO_DATA_V2_W))
                : (cb == sizeof(SP_DRVINFO_DATA_V1_A) || cb == sizeof(SP_DRVINFO_DATA_V2_A));
}
static std::vector<std::string> multi_sz_u16_to_vec(const std::vector<uint8_t> &bytes)
{
    std::vector<std::string> out;
    size_t n = bytes.size() / 2;
    const WCHAR *w = (const WCHAR *)bytes.data();
    size_t i = 0;
    while (i < n && w[i]) {
        size_t j = i;
        while (j < n && w[j]) j++;
        std::vector<WCHAR> tmp(w + i, w + j);
        tmp.push_back(0);
        out.push_back(w2s(tmp.data()));
        i = j + 1;
    }
    return out;
}
static bool parse_driver_ver(const std::string &date_s, const std::string &ver_s, FILETIME_ &ft, uint64_t &ver)
{
    ft = { 0, 0 }; ver = 0;
    int m = 0, d = 0, y = 0;
    if (sscanf(date_s.c_str(), "%d/%d/%d", &m, &d, &y) == 3 || sscanf(date_s.c_str(), "%d-%d-%d", &m, &d, &y) == 3) {
        if (y >= 1601 && m >= 1 && m <= 12 && d >= 1 && d <= 31) {
            struct { WORD wYear, wMonth, wDayOfWeek, wDay, wHour, wMinute, wSecond, wMilliseconds; } st = {
                (WORD)y, (WORD)m, 0, (WORD)d, 0, 0, 0, 0
            };
            typedef BOOL (WINAPI *st2ft_t)(const void *, FILETIME_ *);
            auto fn = (st2ft_t)DEVENUM_CACHED_BUILTIN("kernel32", "SystemTimeToFileTime");
            if (fn) fn(&st, &ft);
        }
    }
    if (!ver_s.empty()) {
        unsigned v[4] = {};
        sscanf(ver_s.c_str(), "%u.%u.%u.%u", &v[0], &v[1], &v[2], &v[3]);
        ver = ((uint64_t)(v[0] & 0xFFFFu) << 48) | ((uint64_t)(v[1] & 0xFFFFu) << 32) |
              ((uint64_t)(v[2] & 0xFFFFu) << 16) | (uint64_t)(v[3] & 0xFFFFu);
    }
    return true;
}
static void scan_inf_for_drivers(const std::string &inf_win_path, DWORD type, bool has_cls, const GUID &want_cls,
                                 const std::vector<std::string> &dev_hwids, const std::vector<std::string> &dev_compats,
                                 std::vector<DriverEntry> &out)
{
    typedef HANDLE (WINAPI *oif_t)(const WCHAR *, const WCHAR *, UINT, UINT *);
    typedef void (WINAPI *cif_t)(HANDLE);
    typedef BOOL (WINAPI *ffl_t)(HANDLE, const WCHAR *, const WCHAR *, INFCONTEXT_ *);
    typedef BOOL (WINAPI *fnl_t)(INFCONTEXT_ *, INFCONTEXT_ *);
    typedef BOOL (WINAPI *gsf_t)(INFCONTEXT_ *, DWORD, WCHAR *, DWORD, DWORD *);
    typedef DWORD (WINAPI *gfc_t)(INFCONTEXT_ *);
    auto oif = (oif_t)DEVENUM_CACHED_BUILTIN("setupapi", "SetupOpenInfFileW");
    auto cif = (cif_t)DEVENUM_CACHED_BUILTIN("setupapi", "SetupCloseInfFile");
    auto ffl = (ffl_t)DEVENUM_CACHED_BUILTIN("setupapi", "SetupFindFirstLineW");
    auto fnl = (fnl_t)DEVENUM_CACHED_BUILTIN("setupapi", "SetupFindNextLine");
    auto gsf = (gsf_t)DEVENUM_CACHED_BUILTIN("setupapi", "SetupGetStringFieldW");
    auto gfc = (gfc_t)DEVENUM_CACHED_BUILTIN("setupapi", "SetupGetFieldCount");
    if (!oif || !cif || !ffl || !fnl || !gsf || !gfc) return;
    tt::U16 winf(inf_win_path.c_str());
    HANDLE hinf = oif(winf.c_str(), NULL, 3 /* INF_STYLE_OLDNT | INF_STYLE_WIN4 */, NULL);
    if (hinf == INVALID_HANDLE_VALUE) return;

    auto field_str = [&](INFCONTEXT_ *c, DWORD idx) -> std::string {
        DWORD need = 0;
        if (!gsf(c, idx, NULL, 0, &need) || !need) return "";
        std::vector<WCHAR> buf(need);
        if (!gsf(c, idx, buf.data(), need, NULL)) return "";
        return w2s(buf.data());
    };
    static const WCHAR k_guid[] = { 'C','l','a','s','s','G','U','I','D',0 };
    static const WCHAR k_prov[] = { 'P','r','o','v','i','d','e','r',0 };
    static const WCHAR k_dver[] = { 'D','r','i','v','e','r','V','e','r',0 };
    static const WCHAR s_ver[]  = { 'V','e','r','s','i','o','n',0 };
    static const WCHAR s_mfg[]  = { 'M','a','n','u','f','a','c','t','u','r','e','r',0 };

    if (type == SPDIT_CLASSDRIVER && has_cls) {
        std::string gs;
        GUID ig{};
        if (!read_inf_version_field(hinf, k_guid, gs) || !parse_guid(gs, ig) || !tt_guid_eq(ig, want_cls)) {
            cif(hinf);
            return;
        }
    }
    std::string provider;
    read_inf_version_field(hinf, k_prov, provider);
    FILETIME_ ft{ 0, 0 }; uint64_t ver = 0;
    {
        INFCONTEXT_ vc{};
        if (ffl(hinf, s_ver, k_dver, &vc)) {
            parse_driver_ver(field_str(&vc, 1), field_str(&vc, 2), ft, ver);
        } else {
            typedef HANDLE (WINAPI *cf_t)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE);
            typedef BOOL (WINAPI *gft_t)(HANDLE, FILETIME_ *, FILETIME_ *, FILETIME_ *);
            typedef BOOL (WINAPI *ch_t)(HANDLE);
            auto cf = (cf_t)DEVENUM_CACHED_BUILTIN("kernel32", "CreateFileW");
            auto gft = (gft_t)DEVENUM_CACHED_BUILTIN("kernel32", "GetFileTime");
            auto ch = (ch_t)DEVENUM_CACHED_BUILTIN("kernel32", "CloseHandle");
            if (cf && gft && ch) {
                HANDLE hf = cf(winf.c_str(), 0, 7, NULL, 3 /* OPEN_EXISTING */, 0, NULL);
                if (hf != INVALID_HANDLE_VALUE) { gft(hf, NULL, NULL, &ft); ch(hf); }
            }
        }
    }
    auto match_rank = [&](const std::string &id, bool &is_hwid) -> int {
        if (id.empty()) return -1;
        for (size_t i = 0; i < dev_hwids.size(); i++)
            if (!strcasecmp(dev_hwids[i].c_str(), id.c_str())) { is_hwid = true; return (int)i; }
        for (size_t i = 0; i < dev_compats.size(); i++)
            if (!strcasecmp(dev_compats[i].c_str(), id.c_str())) { is_hwid = false; return 1000 + (int)i; }
        return -1;
    };
    /* drivers are the OS's: use native OS arch (GetNativeSystemInfo -> .NTamd64 on WoW64, .NTx86 on 32-bit OS) */
    const char *my_arch = "ntamd64";
    {
        typedef void (WINAPI *gsi_t)(void *);
        struct { WORD arch; WORD res; DWORD ps; void *min, *max; ULONG_PTR am; DWORD np, pt, ag; WORD pl, pr; } nsi{};
        if (auto gnsi = (gsi_t)DEVENUM_CACHED_BUILTIN("kernel32", "GetNativeSystemInfo")) {
            gnsi(&nsi);
            if (nsi.arch == 0) my_arch = "ntx86";
            else if (nsi.arch == 12) my_arch = "ntarm64";
        }
    }
    INFCONTEXT_ mc{};
    if (ffl(hinf, s_mfg, NULL, &mc)) {
        do {
            std::string mfg_name = field_str(&mc, 0);
            std::string models_base = field_str(&mc, 1);
            if (models_base.empty()) continue;
            DWORD nfields = gfc(&mc);
            std::vector<std::string> targets;
            for (DWORD fi = 2; fi <= nfields; fi++) {
                std::string t = field_str(&mc, fi);
                if (!t.empty()) targets.push_back(t);
            }
            /* Pick best matching target section: exact arch (NTamd64/NTx86), then plain NT, else undecorated */
            std::string chosen_sec;
            if (targets.empty()) {
                chosen_sec = models_base;
            } else {
                std::string best_arch, best_nt;
                for (const std::string &t : targets) {
                    std::string tl = t;
                    for (char &ch : tl) ch = (char)tolower((unsigned char)ch);
                    if (tl == my_arch || tl.rfind(std::string(my_arch) + ".", 0) == 0) {
                        if (best_arch.empty()) best_arch = models_base + "." + t;
                    } else if (tl == "nt" || tl.rfind("nt.", 0) == 0) {
                        if (best_nt.empty()) best_nt = models_base + "." + t;
                    }
                }
                if (!best_arch.empty()) chosen_sec = best_arch;
                else if (!best_nt.empty()) chosen_sec = best_nt;
                else continue; /* targets only listed foreign architectures */
            }
            tt::U16 wsec(chosen_sec.c_str());
            INFCONTEXT_ lc{};
            if (!ffl(hinf, wsec.c_str(), NULL, &lc)) continue;
            do {
                std::string desc = field_str(&lc, 0);
                std::string inst_sec = field_str(&lc, 1);
                DWORD lfc = gfc(&lc);
                std::vector<std::string> inf_hwids, inf_compats;
                if (lfc >= 2) {
                    std::string h0 = field_str(&lc, 2);
                    if (!h0.empty()) inf_hwids.push_back(h0);
                }
                for (DWORD fi = 3; fi <= lfc; fi++) {
                    std::string cid = field_str(&lc, fi);
                    if (!cid.empty()) inf_compats.push_back(cid);
                }
                DWORD rank = 0xFFFFu;
                if (type == SPDIT_COMPATDRIVER) {
                    int best = -1;
                    for (const std::string &hid : inf_hwids) {
                        bool is_hw = false;
                        int r = match_rank(hid, is_hw);
                        if (r >= 0 && (best < 0 || r < best)) best = r;
                    }
                    for (const std::string &cid : inf_compats) {
                        bool is_hw = false;
                        int r = match_rank(cid, is_hw);
                        if (r >= 0) {
                            int r2 = r + (is_hw ? 2000 : 3000);
                            if (best < 0 || r2 < best) best = r2;
                        }
                    }
                    if (best < 0) continue;
                    rank = (DWORD)best;
                }
                DriverEntry e{};
                e.type = type;
                e.desc = desc;
                e.mfg = mfg_name;
                e.provider = provider;
                e.section = inst_sec;
                e.inf_file = inf_win_path;
                e.hwids = std::move(inf_hwids);
                e.compat = std::move(inf_compats);
                e.date = ft;
                e.version = ver;
                e.rank = rank;
                out.push_back(std::move(e));
            } while (fnl(&lc, &lc));
        } while (fnl(&mc, &mc));
    }
    cif(hinf);
}
static WINAPI BOOL tt_SetupDiBuildDriverInfoList(HANDLE h, SP_DEVINFO_DATA *dev, DWORD type)
{
    SetRef ref(h);
    if (!ref) return FALSE;
    if (type != SPDIT_CLASSDRIVER && type != SPDIT_COMPATDRIVER) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (type == SPDIT_COMPATDRIVER && !dev) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    int ni = -1;
    if (dev && (ni = devinfo_node(ref.get(), dev)) < 0) return FALSE;
    DriverState *ds = dev ? &ref->dev_drivers[ni] : &ref->set_drivers;
    auto &vec = (type == SPDIT_CLASSDRIVER) ? ds->class_drvs : ds->compat_drvs;
    vec.clear();
    const InstallParams *ip = find_install_params(ref.get(), dev);
    std::string drv_path = (ip && !ip->DriverPath.empty()) ? ip->DriverPath : "";
    bool single_inf = ip && (ip->Flags & 0x00010000u /* DI_ENUMSINGLEINF */);

    std::vector<std::string> dev_hwids, dev_compats;
    GUID want_cls = ref->cls;
    bool has_cls = ref->has_cls;
    Node nd{};
    if (dev) {
        nd = node_copy(ni);
        Info info; node_info(nd, info);
        dev_hwids = info.hwids;
        dev_compats = info.compat;
        Prop ph, pc;
        if (node_prop(ni, { DEVPKEY_DEVICE, 3 /* HardwareIds */ }, ph)) dev_hwids = multi_sz_u16_to_vec(ph.d);
        if (node_prop(ni, { DEVPKEY_DEVICE, 4 /* CompatibleIds */ }, pc)) dev_compats = multi_sz_u16_to_vec(pc.d);
        GUID zero_g{};
        if (!has_cls && !tt_guid_eq(info.cls, zero_g)) { want_cls = info.cls; has_cls = true; }
    }

    if (single_inf) {
        if (!drv_path.empty())
            scan_inf_for_drivers(drv_path, type, has_cls, want_cls, dev_hwids, dev_compats, vec);
        return TRUE;
    }

    /* Scan DriverPath directory (or C:\windows\inf) for .inf files */
    bool scanned_drv_dir = false;
    std::string scan_dir = drv_path.empty() ? "C:\\windows\\inf" : drv_path;
    if (char *udir = tt_win_to_unix(scan_dir.c_str())) {
        DIR *d = opendir(udir);
        if (d) {
            if (!drv_path.empty()) scanned_drv_dir = true;
            std::vector<std::string> infs;
            struct dirent *de;
            while ((de = readdir(d)) != nullptr) {
                std::string fn(de->d_name);
                if (fn.size() > 4 && !strcasecmp(fn.c_str() + fn.size() - 4, ".inf"))
                    infs.push_back(fn);
            }
            closedir(d);
            std::sort(infs.begin(), infs.end());
            std::string base = scan_dir;
            if (!base.empty() && base.back() != '\\' && base.back() != '/') base.push_back('\\');
            for (const std::string &fn : infs)
                scan_inf_for_drivers(base + fn, type, has_cls, want_cls, dev_hwids, dev_compats, vec);
        }
        free(udir);
    }
    if (!vec.empty()) return TRUE;

    /* Fallback synthetic inbox entry when not scanning a real caller-specified DriverPath */
    FILETIME_ ft{ 0x80000000u, 0x01C6952Du };   /* 2006-06-21: standard inbox driver timestamp */
    uint64_t ver = ((uint64_t)TT_WIN_MAJOR << 48) | ((uint64_t)TT_WIN_MINOR << 32) | ((uint64_t)TT_WIN_BUILD << 16) | 1ull;
    if (dev && !scanned_drv_dir && !single_inf) {
        Info info; node_info(nd, info);
        std::string sect = info.service.empty() ? "Standard_Inst" : info.service + "_Inst";
        std::string inf_file = drv_path.empty() ? "C:\\windows\\inf\\machine.inf" : drv_path;
        if (drv_path.empty()) {
            if (tt_guid_eq(info.cls, GUID_HIDCLASS)) inf_file = "C:\\windows\\inf\\input.inf";
            else if (tt_guid_eq(info.cls, GUID_MONITORCLASS)) inf_file = "C:\\windows\\inf\\monitor.inf";
            else if (tt_guid_eq(info.cls, GUID_DISPLAYCLASS)) inf_file = "C:\\windows\\inf\\display.inf";
            else if (tt_guid_eq(info.cls, GUID_USBCLASS)) inf_file = "C:\\windows\\inf\\usb.inf";
        }
        std::string provider = "Microsoft";
        if (nd.kind == K_ADAPTER || nd.kind == K_DISK || nd.kind == K_NET) {   /* the driver its driver key names */
            tt_display_driver drv = node_driver(nd);
            if (drv_path.empty()) inf_file = "C:\\windows\\inf\\" + drv.inf;
            provider = drv.provider;
            ft = { (DWORD)drv.date_ft, (DWORD)(drv.date_ft >> 32) };
            ver = drv.version_num;
        }
        vec.push_back({ type, info.desc.empty() ? "Generic Device" : info.desc, info.mfg, provider,
                        sect, inf_file, info.hwids, info.compat, ft, ver });
    } else if (!dev && ref->has_cls && !scanned_drv_dir) {
        for (auto &c : classes)
            if (tt_guid_eq(c.guid, ref->cls)) {
                vec.push_back({ type, c.desc, "(Standard system devices)", "Microsoft",
                                "Standard_Inst", drv_path.empty() ? "C:\\windows\\inf\\machine.inf" : drv_path,
                                {}, {}, ft, ver });
                break;
            }
    }
    return TRUE;
}
static WINAPI BOOL tt_SetupDiDestroyDriverInfoList(HANDLE h, SP_DEVINFO_DATA *dev, DWORD type)
{
    SetRef ref(h);
    if (!ref) return FALSE;
    if (type != SPDIT_CLASSDRIVER && type != SPDIT_COMPATDRIVER) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    DriverState *ds = get_driver_state(ref.get(), dev);
    if (!ds) return FALSE;
    if (type == SPDIT_CLASSDRIVER) ds->class_drvs.clear();
    else ds->compat_drvs.clear();
    if (ds->sel_type == type) { ds->sel_type = SPDIT_NODRIVER; ds->sel_idx = 0; }
    return TRUE;
}
static BOOL enum_driver_info(HANDLE h, SP_DEVINFO_DATA *dev, DWORD type, DWORD index, void *out, bool wide)
{
    DWORD cb = 0;
    bool out_ok = out && tt_mem_readable(out, 4);
    if (out_ok) {
        memcpy(&cb, out, 4);
        out_ok = valid_drvinfo_cb(cb, wide) && tt_mem_writable(out, cb);
    }
    DriverEntry entry{};
    {
        SetRef ref(h);
        if (!ref) return FALSE;
        if (type != SPDIT_CLASSDRIVER && type != SPDIT_COMPATDRIVER) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        if (!out_ok) { tt_set_last_error(ERROR_INVALID_USER_BUFFER); return FALSE; }
        const DriverState *ds = find_driver_state(ref.get(), dev);
        if (!ds) return FALSE;
        const auto &vec = (type == SPDIT_CLASSDRIVER) ? ds->class_drvs : ds->compat_drvs;
        if (index >= vec.size()) { tt_set_last_error(ERROR_NO_MORE_ITEMS); return FALSE; }
        entry = vec[index];
    }
    fill_drvinfo(entry, index, out, cb, wide);
    return TRUE;
}
static WINAPI BOOL tt_SetupDiEnumDriverInfoW(HANDLE h, SP_DEVINFO_DATA *d, DWORD t, DWORD i, void *o) { return enum_driver_info(h, d, t, i, o, true); }
static WINAPI BOOL tt_SetupDiEnumDriverInfoA(HANDLE h, SP_DEVINFO_DATA *d, DWORD t, DWORD i, void *o) { return enum_driver_info(h, d, t, i, o, false); }
static BOOL get_selected_driver(HANDLE h, SP_DEVINFO_DATA *dev, void *out, bool wide)
{
    DWORD cb = 0;
    bool out_readable = out && tt_mem_readable(out, 4);
    if (out_readable) memcpy(&cb, out, 4);
    bool out_writable = out_readable && valid_drvinfo_cb(cb, wide) && tt_mem_writable(out, cb);
    DriverEntry entry{};
    size_t sel_idx = 0;
    {
        SetRef ref(h);
        if (!ref) return FALSE;
        if (!out_readable) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        if (!out_writable) { tt_set_last_error(ERROR_INVALID_USER_BUFFER); return FALSE; }
        const DriverState *ds = find_driver_state(ref.get(), dev);
        if (!ds) return FALSE;
        if (ds->sel_type == SPDIT_NODRIVER) { tt_set_last_error(ERROR_NO_DRIVER_SELECTED); return FALSE; }
        const auto &vec = (ds->sel_type == SPDIT_CLASSDRIVER) ? ds->class_drvs : ds->compat_drvs;
        if (ds->sel_idx >= vec.size()) { tt_set_last_error(ERROR_NO_DRIVER_SELECTED); return FALSE; }
        entry = vec[ds->sel_idx];
        sel_idx = ds->sel_idx;
    }
    fill_drvinfo(entry, sel_idx, out, cb, wide);
    return TRUE;
}
static WINAPI BOOL tt_SetupDiGetSelectedDriverW(HANDLE h, SP_DEVINFO_DATA *d, void *o) { return get_selected_driver(h, d, o, true); }
static WINAPI BOOL tt_SetupDiGetSelectedDriverA(HANDLE h, SP_DEVINFO_DATA *d, void *o) { return get_selected_driver(h, d, o, false); }
static BOOL set_selected_driver(HANDLE h, SP_DEVINFO_DATA *dev, void *in, bool wide)
{
    DWORD cb = 0, dtype = 0;
    ULONG_PTR res = 0;
    bool in_ok = true;
    if (in) {
        if (!tt_mem_readable(in, 4)) in_ok = false;
        else {
            memcpy(&cb, in, 4);
            if (!valid_drvinfo_cb(cb, wide) || !tt_mem_readable(in, cb)) in_ok = false;
            else {
                memcpy(&dtype, (const char *)in + 4, 4);
                memcpy(&res, (const char *)in + 8, sizeof(ULONG_PTR));
            }
        }
    }
    SetRef ref(h);
    if (!ref) return FALSE;
    DriverState *ds = get_driver_state(ref.get(), dev);
    if (!ds) return FALSE;
    if (!in) { ds->sel_type = SPDIT_NODRIVER; ds->sel_idx = 0; return TRUE; }
    if (!in_ok) { tt_set_last_error(ERROR_INVALID_USER_BUFFER); return FALSE; }
    if (dtype != SPDIT_CLASSDRIVER && dtype != SPDIT_COMPATDRIVER) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    const auto &vec = (dtype == SPDIT_CLASSDRIVER) ? ds->class_drvs : ds->compat_drvs;
    if (res >= 1 && res <= vec.size()) {
        ds->sel_type = dtype; ds->sel_idx = (size_t)res - 1;
        return TRUE;
    }
    tt_set_last_error(ERROR_INVALID_PARAMETER);
    return FALSE;
}
static WINAPI BOOL tt_SetupDiSetSelectedDriverW(HANDLE h, SP_DEVINFO_DATA *d, void *i) { return set_selected_driver(h, d, i, true); }
static WINAPI BOOL tt_SetupDiSetSelectedDriverA(HANDLE h, SP_DEVINFO_DATA *d, void *i) { return set_selected_driver(h, d, i, false); }
static BOOL get_driver_info_detail(HANDLE h, SP_DEVINFO_DATA *dev, const void *drv, void *detail, DWORD size, DWORD *req, bool wide)
{
    DWORD dcb = 0, dtype = 0;
    ULONG_PTR res = 0;
    bool drv_ok = drv && tt_mem_readable(drv, 4);
    if (drv_ok) {
        memcpy(&dcb, drv, 4);
        drv_ok = valid_drvinfo_cb(dcb, wide) && tt_mem_readable(drv, dcb);
        if (drv_ok) {
            memcpy(&dtype, (const char *)drv + 4, 4);
            memcpy(&res, (const char *)drv + 8, sizeof(ULONG_PTR));
        }
    }
    const DWORD hdr_size = wide ? (DWORD)sizeof(SP_DRVINFO_DETAIL_DATA_W) : (DWORD)sizeof(SP_DRVINFO_DETAIL_DATA_A);
    const DWORD hw_off = wide ? (DWORD)offsetof(SP_DRVINFO_DETAIL_DATA_W, HardwareID) : (DWORD)offsetof(SP_DRVINFO_DETAIL_DATA_A, HardwareID);
    DWORD det_cb = 0;
    bool det_ok = !detail || (size >= hdr_size && tt_mem_writable(detail, hdr_size));
    if (detail && det_ok) memcpy(&det_cb, detail, 4);
    bool req_ok = !req || tt_mem_writable(req, sizeof *req);
    DriverEntry e{};
    {
        SetRef ref(h);
        if (!ref) return FALSE;
        if (!drv_ok) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        const DriverState *ds = find_driver_state(ref.get(), dev);
        if (!ds) return FALSE;
        if (dtype != SPDIT_CLASSDRIVER && dtype != SPDIT_COMPATDRIVER) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        const auto &vec = (dtype == SPDIT_CLASSDRIVER) ? ds->class_drvs : ds->compat_drvs;
        if (res < 1 || res > vec.size()) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        e = vec[(size_t)res - 1];
    }
    if ((!detail && size) || !req_ok) { tt_set_last_error(ERROR_INVALID_USER_BUFFER); return FALSE; }
    if (detail && (!det_ok || det_cb != hdr_size)) { tt_set_last_error(ERROR_INVALID_USER_BUFFER); return FALSE; }
    DWORD compat_off = 0, compat_len = 0;
    std::vector<uint8_t> id_bytes;
    if (wide) {
        std::vector<WCHAR> ids;
        auto push_w = [&](const std::string &s) {
            DWORD n = put_w(s, NULL, 0);
            size_t o = ids.size();
            ids.resize(o + n);
            put_w(s, ids.data() + o, n);
        };
        if (!e.hwids.empty()) push_w(e.hwids[0]);
        else if (!e.compat.empty()) ids.push_back(0);
        if (!e.compat.empty()) {
            compat_off = (DWORD)ids.size();
            for (const auto &c : e.compat) push_w(c);
            ids.push_back(0);
            compat_len = (DWORD)ids.size() - compat_off;
        } else {
            ids.push_back(0);
        }
        id_bytes.resize(ids.size() * 2);
        memcpy(id_bytes.data(), ids.data(), id_bytes.size());
    } else {
        std::vector<char> ids;
        auto push_a = [&](const std::string &s) {
            DWORD n = put_a(s, NULL, 0);
            size_t o = ids.size();
            ids.resize(o + n);
            put_a(s, ids.data() + o, n);
        };
        if (!e.hwids.empty()) push_a(e.hwids[0]);
        else if (!e.compat.empty()) ids.push_back(0);
        if (!e.compat.empty()) {
            compat_off = (DWORD)ids.size();
            for (const auto &c : e.compat) push_a(c);
            ids.push_back(0);
            compat_len = (DWORD)ids.size() - compat_off;
        } else {
            ids.push_back(0);
        }
        id_bytes.assign(ids.begin(), ids.end());
    }
    DWORD need = hw_off + (DWORD)id_bytes.size();
    if (need < hdr_size) need = hdr_size;
    if (req) *req = need;
    if (detail) {
        if (wide) {
            struct DetailW { SP_DRVINFO_DETAIL_DATA_W out; WCHAR sn[256], fn[260], dn[256]; };
            std::unique_ptr<DetailW> dw(new (std::nothrow) DetailW{});
            if (!dw) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
            dw->out.cbSize = hdr_size;
            dw->out.InfDate = e.date;
            dw->out.CompatIDsOffset = compat_off;
            dw->out.CompatIDsLength = compat_len;
            copy_trunc_w(e.section, dw->sn, 256);
            copy_trunc_w(e.inf_file, dw->fn, 260);
            copy_trunc_w(e.desc, dw->dn, 256);
            memcpy(dw->out.SectionName, dw->sn, sizeof dw->sn);
            memcpy(dw->out.InfFileName, dw->fn, sizeof dw->fn);
            memcpy(dw->out.DrvDescription, dw->dn, sizeof dw->dn);
            memcpy(detail, &dw->out, hdr_size);
        } else {
            struct DetailA { SP_DRVINFO_DETAIL_DATA_A out; char sn[256], fn[260], dn[256]; };
            std::unique_ptr<DetailA> da(new (std::nothrow) DetailA{});
            if (!da) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
            da->out.cbSize = hdr_size;
            da->out.InfDate = e.date;
            da->out.CompatIDsOffset = compat_off;
            da->out.CompatIDsLength = compat_len;
            copy_trunc_a(e.section, da->sn, 256);
            copy_trunc_a(e.inf_file, da->fn, 260);
            copy_trunc_a(e.desc, da->dn, 256);
            memcpy(da->out.SectionName, da->sn, sizeof da->sn);
            memcpy(da->out.InfFileName, da->fn, sizeof da->fn);
            memcpy(da->out.DrvDescription, da->dn, sizeof da->dn);
            memcpy(detail, &da->out, hdr_size);
        }
        if (size >= need) {
            DWORD avail = size - hw_off;
            DWORD to_copy = std::min<DWORD>(avail, (DWORD)id_bytes.size());
            if (to_copy) {
                if (!tt_mem_writable((char *)detail + hw_off, to_copy)) { tt_set_last_error(ERROR_INVALID_USER_BUFFER); return FALSE; }
                memcpy((char *)detail + hw_off, id_bytes.data(), to_copy);
            }
        }
    }
    if (!detail) { tt_set_last_error(ERROR_INVALID_USER_BUFFER); return FALSE; }
    if (size < need) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    return TRUE;
}
static WINAPI BOOL tt_SetupDiGetDriverInfoDetailW(HANDLE h, SP_DEVINFO_DATA *dev, const void *drv, void *det, DWORD sz, DWORD *req)
{ return get_driver_info_detail(h, dev, drv, det, sz, req, true); }
static WINAPI BOOL tt_SetupDiGetDriverInfoDetailA(HANDLE h, SP_DEVINFO_DATA *dev, const void *drv, void *det, DWORD sz, DWORD *req)
{ return get_driver_info_detail(h, dev, drv, det, sz, req, false); }
static BOOL select_best_compat_drv_locked(DevSet *s, SP_DEVINFO_DATA *dev)
{
    DriverState *ds = get_driver_state(s, dev);
    if (!ds) return FALSE;
    if (!ds->compat_drvs.empty()) {
        DWORD best_idx = 0;
        for (DWORD i = 1; i < (DWORD)ds->compat_drvs.size(); i++) {
            if (ds->compat_drvs[i].rank < ds->compat_drvs[best_idx].rank) best_idx = i;
        }
        ds->sel_type = SPDIT_COMPATDRIVER;
        ds->sel_idx = best_idx;
        return TRUE;
    }
    tt_set_last_error(ERROR_NO_DRIVER_SELECTED);
    return FALSE;
}
static WINAPI BOOL tt_SetupDiSelectBestCompatDrv(HANDLE h, SP_DEVINFO_DATA *dev)
{
    SetRef ref(h);
    if (!ref) return FALSE;
    return select_best_compat_drv_locked(ref.get(), dev);
}
static bool install_selected_driver_files_impl(const DriverEntry &sel, const InstallParams *ip)
{
    if (sel.inf_file.empty() || sel.section.empty()) return true;
    typedef HANDLE (WINAPI *oif_t)(const WCHAR *, const WCHAR *, UINT, UINT *);
    typedef void (WINAPI *cif_t)(HANDLE);
    typedef BOOL (WINAPI *ffl_t)(HANDLE, const WCHAR *, const WCHAR *, INFCONTEXT_ *);
    typedef BOOL (WINAPI *ifisw_t)(HWND, HANDLE, const WCHAR *, UINT, HANDLE, const WCHAR *, UINT, void *, void *, HANDLE, void *);
    typedef BOOL (WINAPI *ifisa_t)(HWND, HANDLE, const char *, UINT, HANDLE, const char *, UINT, void *, void *, HANDLE, void *);
    typedef LONG (WINAPI *dsf_t)(const WCHAR *, void *, void *, WORD, void *, WCHAR *, DWORD *);
    typedef void (WINAPI *gsi_t)(void *);
    auto oif = (oif_t)DEVENUM_CACHED_BUILTIN("setupapi", "SetupOpenInfFileW");
    auto cif = (cif_t)DEVENUM_CACHED_BUILTIN("setupapi", "SetupCloseInfFile");
    auto ffl = (ffl_t)DEVENUM_CACHED_BUILTIN("setupapi", "SetupFindFirstLineW");
    auto ifisw = (ifisw_t)DEVENUM_CACHED_BUILTIN("setupapi", "SetupInstallFromInfSectionW");
    auto ifisa = (ifisa_t)DEVENUM_CACHED_BUILTIN("setupapi", "SetupInstallFromInfSectionA");
    auto dsf = (dsf_t)DEVENUM_CACHED_BUILTIN("setupapi", "DriverStoreFindDriverPackageW");
    if (!oif || !cif || !ffl || !ifisw) return true;

    std::string inf_to_open = sel.inf_file;
    struct { WORD arch; WORD res; DWORD ps; void *min, *max; ULONG_PTR am; DWORD np, pt, ag; WORD pl, pr; } si{}, nsi{};
    if (auto gsi = (gsi_t)DEVENUM_CACHED_BUILTIN("kernel32", "GetSystemInfo")) gsi(&si);
    if (auto gnsi = (gsi_t)DEVENUM_CACHED_BUILTIN("kernel32", "GetNativeSystemInfo")) gnsi(&nsi);
    else nsi = si;
    std::string src_root;
    /* If the selected INF is a published C:\windows\inf\oem*.inf, resolve its DriverStore package dir for source files. */
    if (dsf) {
        tt::U16 winf_orig(sel.inf_file.c_str());
        WCHAR staged[520]{};
        DWORD slen = 520;
        if (dsf(winf_orig.c_str(), nullptr, nullptr, si.arch, nullptr, staged, &slen) == 0 && staged[0]) {
            inf_to_open = w2s(staged);
        }
    }
    size_t sl = inf_to_open.find_last_of("\\/");
    if (sl != std::string::npos) src_root = inf_to_open.substr(0, sl);

    tt::U16 winf(inf_to_open.c_str());
    HANDLE hinf = oif(winf.c_str(), NULL, 3 /* INF_STYLE_OLDNT | INF_STYLE_WIN4 */, NULL);
    if (hinf == INVALID_HANDLE_VALUE) return true;

    /* Pick decorated install section (.<native_arch> -> .<proc_arch> -> .nt -> plain) */
    auto arch_sfx_of = [](WORD a) -> const char * {
        return (a == 9) ? ".ntamd64" : (a == 0) ? ".ntx86" : (a == 12) ? ".ntarm64" : "";
    };
    const char *nsfx = arch_sfx_of(nsi.arch);
    const char *psfx = (si.arch != nsi.arch) ? arch_sfx_of(si.arch) : "";
    std::string chosen = sel.section;
    const std::string cands[4] = {
        nsfx[0] ? (sel.section + nsfx) : std::string(),
        psfx[0] ? (sel.section + psfx) : std::string(),
        sel.section + ".nt",
        sel.section
    };
    for (const auto &c : cands) {
        if (c.empty()) continue;
        tt::U16 wc(c.c_str());
        INFCONTEXT_ ic{};
        if (ffl(hinf, wc.c_str(), NULL, &ic)) { chosen = c; break; }
    }

    typedef void *(WINAPI *init_cb_t)(HWND);
    typedef void (WINAPI *term_cb_t)(void *);
    auto init_cb = (init_cb_t)DEVENUM_CACHED_BUILTIN("setupapi", "SetupInitDefaultQueueCallback");
    auto term_cb = (term_cb_t)DEVENUM_CACHED_BUILTIN("setupapi", "SetupTermDefaultQueueCallback");
    void *def_cb_fn = DEVENUM_CACHED_BUILTIN("setupapi", "SetupDefaultQueueCallbackW");
    if (ip && ip->InstallMsgHandler && !tt_code_callable(ip->InstallMsgHandler)) {
        cif(hinf);
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return false;
    }
    tt::UnwindUndo hinf_undo(hinf, [](void *p) {
        if (p && p != INVALID_HANDLE_VALUE) {
            if (auto f = (void (WINAPI *)(HANDLE))DEVENUM_CACHED_BUILTIN("setupapi", "SetupCloseInfFile")) f((HANDLE)p);
        }
    });
    void *def_ctx = (!ip || !ip->InstallMsgHandler) && init_cb ? init_cb(NULL) : NULL;
    tt::UnwindUndo ctx_undo(def_ctx, [](void *p) {
        if (p) {
            if (auto f = (void (WINAPI *)(void *))DEVENUM_CACHED_BUILTIN("setupapi", "SetupTermDefaultQueueCallback")) f(p);
        }
    });

    auto run_sec = [&](const std::string &sec) -> bool {
        tt::U16 wsec(sec.c_str());
        INFCONTEXT_ ic{};
        if (!ffl(hinf, wsec.c_str(), NULL, &ic)) return true;
        BOOL ok;
        if (ip && ip->InstallMsgHandler && ip->msg_handler_ansi && ifisa) {
            ok = ifisa(ip->hwndParent, hinf, sec.c_str(), 0x10 /* SPINST_FILES */, NULL,
                       src_root.empty() ? NULL : src_root.c_str(), 0,
                       ip->InstallMsgHandler, ip->InstallMsgHandlerContext, NULL, NULL);
        } else {
            tt::U16 wroot(src_root.c_str());
            void *cb = (ip && ip->InstallMsgHandler) ? ip->InstallMsgHandler : def_cb_fn;
            void *ctx = (ip && ip->InstallMsgHandler) ? ip->InstallMsgHandlerContext : def_ctx;
            ok = ifisw(ip ? ip->hwndParent : NULL, hinf, wsec.c_str(), 0x10 /* SPINST_FILES */, NULL,
                       src_root.empty() ? NULL : wroot.c_str(), 0,
                       cb, ctx, NULL, NULL);
        }
        return ok != FALSE;
    };

    bool ok = run_sec(chosen);
    if (ok) {
        std::string co_sec = chosen + ".CoInstallers";
        tt::U16 wco(co_sec.c_str());
        INFCONTEXT_ ic{};
        if (ffl(hinf, wco.c_str(), NULL, &ic)) ok = run_sec(co_sec);
        else if (chosen != sel.section) ok = run_sec(sel.section + ".CoInstallers");
    }
    ctx_undo.end();
    if (def_ctx && term_cb) term_cb(def_ctx);
    hinf_undo.end();
    cif(hinf);
    if (!ok) {
        DWORD e = tt_get_last_error();
        if (e == 1223 /* ERROR_CANCELLED */ || e == 32 /* ERROR_SHARING_VIOLATION */ || e == 0)
            tt_set_last_error(995 /* ERROR_OPERATION_ABORTED */);
        return false;
    }
    return true;
}

static bool get_selected_driver_copy(DevSet *s, SP_DEVINFO_DATA *dev, DriverEntry &out, InstallParams &ip_out)
{
    const DriverState *ds = find_driver_state(s, dev);
    const DriverState *use = (ds && ds->sel_type != SPDIT_NODRIVER) ? ds : (dev && s->set_drivers.sel_type != SPDIT_NODRIVER ? &s->set_drivers : nullptr);
    if (!use) return false;
    const auto &vec = (use->sel_type == SPDIT_CLASSDRIVER) ? use->class_drvs : use->compat_drvs;
    if (use->sel_idx >= vec.size()) return false;
    out = vec[use->sel_idx];
    if (const InstallParams *ip = find_install_params(s, dev)) ip_out = *ip;
    return true;
}

static WINAPI BOOL tt_SetupDiInstallDevice(HANDLE h, SP_DEVINFO_DATA *dev)
{
    if (!h && !dev) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    DriverEntry sel{};
    InstallParams ip{};
    bool has_sel = false;
    int ni = -1;
    {
        SetRef ref(h);
        if (!ref) return FALSE;
        ni = devinfo_node(ref.get(), dev);
        if (ni < 0) return FALSE;
        has_sel = get_selected_driver_copy(ref.get(), dev, sel, ip);
    }
    if (has_sel && !install_selected_driver_files_impl(sel, &ip)) return FALSE;
    PendingInstallGuard guard_;
    {
        tt::SysvScopedLock l(nodes_lock);
        if (ni >= 0 && (size_t)ni < nodes.size()) {
            nodes[ni].registered = true;
            nodes[ni].present = true;
        }
    }
    return TRUE;
}
static WINAPI BOOL tt_SetupDiInstallDeviceInterfaces(HANDLE h, SP_DEVINFO_DATA *dev)
{
    if (!h && !dev) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    SetRef ref(h);
    if (!ref) return FALSE;
    int ni = devinfo_node(ref.get(), dev);
    if (ni < 0) return FALSE;
    tt::SysvScopedLock l(nodes_lock);
    for (auto &ci : custom_ifaces) if (ci.ni == ni) ci.active = true;
    return TRUE;
}
static WINAPI BOOL tt_SetupDiInstallDriverFiles(HANDLE h, SP_DEVINFO_DATA *dev)
{
    if (!h && !dev) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    DriverEntry sel{};
    InstallParams ip{};
    {
        SetRef ref(h);
        if (!ref) return FALSE;
        if (dev && devinfo_node(ref.get(), dev) < 0) return FALSE;
        if (!get_selected_driver_copy(ref.get(), dev, sel, ip)) {
            tt_set_last_error(ERROR_NO_DRIVER_SELECTED);
            return FALSE;
        }
    }
    return install_selected_driver_files_impl(sel, &ip) ? TRUE : FALSE;
}
static WINAPI BOOL tt_SetupDiRegisterCoDeviceInstallers(HANDLE h, SP_DEVINFO_DATA *dev)
{
    if (!h && !dev) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    SetRef ref(h);
    if (!ref) return FALSE;
    if (devinfo_node(ref.get(), dev) < 0) return FALSE;
    return TRUE;
}
struct COINSTALLER_CTX_ {
    BOOL PostProcessing;
    DWORD InstallResult;
    void *PrivateData;
};
typedef DWORD (WINAPI *class_inst_fn)(DWORD, HANDLE, SP_DEVINFO_DATA *);
typedef DWORD (WINAPI *coinst_fn)(DWORD, HANDLE, SP_DEVINFO_DATA *, COINSTALLER_CTX_ *);
static bool load_installer_entry(const std::string &spec, const char *default_entry, HMODULE &out_mod, void *&out_fn)
{
    out_mod = NULL; out_fn = nullptr;
    std::string dll = spec, entry = default_entry;
    size_t comma = spec.find(',');
    if (comma != std::string::npos) {
        dll = spec.substr(0, comma);
        entry = spec.substr(comma + 1);
    }
    while (!dll.empty() && (dll.back() == ' ' || dll.back() == '\t')) dll.pop_back();
    size_t epos = entry.find_first_not_of(" \t");
    if (epos == std::string::npos) entry.clear();
    else if (epos > 0) entry.erase(0, epos);
    while (!entry.empty() && (entry.back() == ' ' || entry.back() == '\t')) entry.pop_back();
    if (dll.empty()) return false;
    if (entry.empty()) entry = default_entry;
    typedef HMODULE (WINAPI *lla_t)(const char *);
    typedef void *(WINAPI *gpa_t)(HMODULE, const char *);
    typedef BOOL (WINAPI *fl_t)(HMODULE);
    auto lla = (lla_t)DEVENUM_CACHED_BUILTIN("kernel32", "LoadLibraryA");
    auto gpa = (gpa_t)DEVENUM_CACHED_BUILTIN("kernel32", "GetProcAddress");
    auto fl  = (fl_t)DEVENUM_CACHED_BUILTIN("kernel32", "FreeLibrary");
    if (!lla || !gpa) return false;
    HMODULE m = lla(dll.c_str());
    if (!m) return false;
    void *fn = gpa(m, entry.c_str());
    if (!fn || !tt_code_callable(fn)) { if (fl) fl(m); return false; }
    out_mod = m; out_fn = fn;
    return true;
}
static void free_installer_mod_undo(void *p)
{
    if (!p || tt_unwind_ending) return;
    if (auto fl = (BOOL (WINAPI *)(HMODULE))DEVENUM_CACHED_BUILTIN("kernel32", "FreeLibrary"))
        fl((HMODULE)p);
}
static void load_class_installers(const GUID &cls, std::string &out_ci, std::vector<std::string> &out_co)
{
    out_ci.clear(); out_co.clear();
    std::string gs = guid_str(cls);
    DWORD t = 0; std::vector<uint8_t> v;
    if (reg_read_val(HKEY_LOCAL_MACHINE_, "SYSTEM\\CurrentControlSet\\Control\\Class\\" + gs, "Installer32", &t, v) &&
        reg_is_string(t) && v.size() >= 2) {
        v.push_back(0); v.push_back(0);
        out_ci = w2s((const WCHAR *)v.data());
    }
    v.clear(); t = 0;
    if (reg_read_val(HKEY_LOCAL_MACHINE_, "SYSTEM\\CurrentControlSet\\Control\\CoDeviceInstallers", gs.c_str(), &t, v) &&
        reg_is_string(t) && v.size() >= 2) {
        if (t == 7 /* REG_MULTI_SZ */) out_co = multi_sz_u16_to_vec(v);
        else { v.push_back(0); v.push_back(0); std::string s = w2s((const WCHAR *)v.data()); if (!s.empty()) out_co.push_back(s); }
    }
}
struct InstallerSpecs {
    std::string ci;
    std::vector<std::string> co;
};
struct LoadedCo { HMODULE mod; coinst_fn fn; COINSTALLER_CTX_ ctx; bool want_post; };
static void delete_installer_specs(void *p) { delete static_cast<InstallerSpecs *>(p); }
static void drain_loaded_cos(void *p)
{
    auto *v = static_cast<std::vector<LoadedCo> *>(p);
    if (!v || tt_unwind_ending) return;
    auto fl_fn = (BOOL (WINAPI *)(HMODULE))DEVENUM_CACHED_BUILTIN("kernel32", "FreeLibrary");
    tt::UnwindUndo retry(v, drain_loaded_cos);
    while (!v->empty()) {
        HMODULE mod = v->back().mod;
        v->pop_back();
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        if (mod && fl_fn) fl_fn(mod);
    }
    retry.end();
    delete v;
}
static void invoke_destroy_private_data(HANDLE h, bool has_cls, const GUID &cls)
{
    if (!has_cls) return;
    auto *specs = new (std::nothrow) InstallerSpecs();
    if (!specs) return;
    tt::UnwindUndo specs_undo(specs, delete_installer_specs);
    load_class_installers(cls, specs->ci, specs->co);
    typedef BOOL (WINAPI *fl_t)(HMODULE);
    auto fl = (fl_t)DEVENUM_CACHED_BUILTIN("kernel32", "FreeLibrary");
    for (const std::string &cs : specs->co) {
        HMODULE m = NULL; void *fn = nullptr;
        if (load_installer_entry(cs, "CoDeviceInstall", m, fn)) {
            tt::UnwindUndo m_undo(m, free_installer_mod_undo);
            COINSTALLER_CTX_ ctx = { FALSE, 0, nullptr };
            if (tt_code_callable(fn)) { tt::AppCall app; ((coinst_fn)fn)(0x0C /* DIF_DESTROYPRIVATEDATA */, h, NULL, &ctx); }
            m_undo.end();
            if (fl) fl(m);
        }
    }
    if (!specs->ci.empty()) {
        HMODULE m = NULL; void *fn = nullptr;
        if (load_installer_entry(specs->ci, "ClassInstall", m, fn)) {
            tt::UnwindUndo m_undo(m, free_installer_mod_undo);
            if (tt_code_callable(fn)) { tt::AppCall app; ((class_inst_fn)fn)(0x0C /* DIF_DESTROYPRIVATEDATA */, h, NULL); }
            m_undo.end();
            if (fl) fl(m);
        }
    }
    specs_undo.end();
    delete specs;
}
static WINAPI BOOL tt_SetupDiCallClassInstaller(DWORD dif, HANDLE h, SP_DEVINFO_DATA *dev)
{
    if (!dif && !h && !dev) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    bool has_cls = false;
    GUID cls{};
    {
        SetRef ref(h);
        if (!ref) return FALSE;
        if (dev) {
            int ni = devinfo_node(ref.get(), dev);
            if (ni < 0) return FALSE;
            Info info; node_info(node_copy(ni), info);
            cls = info.cls;
            has_cls = true;
        } else if (ref->has_cls) {
            cls = ref->cls;
            has_cls = true;
        }
    }
    auto *specs = new (std::nothrow) InstallerSpecs();
    if (!specs) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    tt::UnwindUndo specs_undo(specs, delete_installer_specs);
    if (has_cls) load_class_installers(cls, specs->ci, specs->co);

    typedef BOOL (WINAPI *fl_t)(HMODULE);
    auto fl = (fl_t)DEVENUM_CACHED_BUILTIN("kernel32", "FreeLibrary");
    auto *cos = new (std::nothrow) std::vector<LoadedCo>();
    if (!cos) { specs_undo.end(); delete specs; tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    tt::UnwindUndo cos_undo(cos, drain_loaded_cos);
    DWORD res = 0;
    bool aborted = false;
    for (const std::string &cs : specs->co) {
        HMODULE m = NULL; void *fn = nullptr;
        if (!load_installer_entry(cs, "CoDeviceInstall", m, fn)) continue;
        tt::UnwindUndo m_undo(m, free_installer_mod_undo);
        COINSTALLER_CTX_ ctx = { FALSE, 0, nullptr };
        DWORD rc = 0;
        if (tt_code_callable(fn)) { tt::AppCall app; rc = ((coinst_fn)fn)(dif, h, dev, &ctx); }
        m_undo.end();
        if (rc == 0xE0000226u /* ERROR_DI_POSTPROCESSING_REQUIRED */) {
            if (!tt::try_vec_grow(*cos, cos->size() + 1u)) {
                if (fl) fl(m);
                res = ERROR_NOT_ENOUGH_MEMORY;
                aborted = true;
                break;
            }
            cos->push_back({ m, (coinst_fn)fn, ctx, true });
        } else if (rc == 0) {
            if (fl) fl(m);
        } else {
            if (fl) fl(m);
            res = rc;
            aborted = true;
            break;
        }
    }

    if (!aborted) {
        bool run_default = true;
        if (!specs->ci.empty()) {
            HMODULE m = NULL; void *fn = nullptr;
            if (load_installer_entry(specs->ci, "ClassInstall", m, fn)) {
                tt::UnwindUndo m_undo(m, free_installer_mod_undo);
                DWORD rc = ERROR_DI_DO_DEFAULT;
                if (tt_code_callable(fn)) { tt::AppCall app; rc = ((class_inst_fn)fn)(dif, h, dev); }
                m_undo.end();
                if (fl) fl(m);
                if (rc != ERROR_DI_DO_DEFAULT) {
                    res = rc;
                    run_default = false;
                }
            }
        }
        if (run_default) {
            BOOL ok = FALSE;
            switch (dif) {
            case 0x19 /* DIF_REGISTERDEVICE */:
                ok = dev ? tt_SetupDiRegisterDeviceInfo(h, dev, 0, NULL, NULL, NULL) : (tt_set_last_error(ERROR_INVALID_PARAMETER), FALSE);
                res = ok ? 0 : tt_get_last_error();
                break;
            case 0x05 /* DIF_REMOVE */:
                ok = dev ? tt_SetupDiRemoveDevice(h, dev) : (tt_set_last_error(ERROR_INVALID_PARAMETER), FALSE);
                res = ok ? 0 : tt_get_last_error();
                break;
            case 0x17 /* DIF_SELECTBESTCOMPATDRV */:
                ok = tt_SetupDiSelectBestCompatDrv(h, dev);
                res = ok ? 0 : tt_get_last_error();
                break;
            case 0x02 /* DIF_INSTALLDEVICE */:
                ok = tt_SetupDiInstallDevice(h, dev);
                res = ok ? 0 : tt_get_last_error();
                break;
            case 0x15 /* DIF_INSTALLDEVICEFILES */:
                ok = tt_SetupDiInstallDriverFiles(h, dev);
                res = ok ? 0 : tt_get_last_error();
                break;
            case 0x20 /* DIF_INSTALLINTERFACES */:
                ok = tt_SetupDiInstallDeviceInterfaces(h, dev);
                res = ok ? 0 : tt_get_last_error();
                break;
            case 0x22 /* DIF_REGISTER_COINSTALLERS */:
                ok = tt_SetupDiRegisterCoDeviceInstallers(h, dev);
                res = ok ? 0 : tt_get_last_error();
                break;
            case 0x0C /* DIF_DESTROYPRIVATEDATA */:
            case 0x12 /* DIF_PROPERTYCHANGE */:
                res = 0;
                break;
            default:
                res = ERROR_DI_DO_DEFAULT;
                break;
            }
        }
    }

    while (!cos->empty()) {
        auto &cur = cos->back();
        if (cur.want_post && tt_code_callable((const void *)cur.fn)) {
            COINSTALLER_CTX_ pctx = cur.ctx;
            pctx.PostProcessing = TRUE;
            pctx.InstallResult = res;
            DWORD prc = 0;
            { tt::AppCall app; prc = cur.fn(dif, h, dev, &pctx); }
            cur.ctx = pctx;
            if (prc != 0 && res == 0) res = prc;
        }
        HMODULE mod = cur.mod;
        cos->pop_back();
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        if (mod && fl) fl(mod);
    }
    cos_undo.end();
    delete cos;
    specs_undo.end();
    delete specs;

    if (res != 0) { tt_set_last_error(res); return FALSE; }
    tt_set_last_error(0);
    return TRUE;
}

/* ---- Remaining SetupDi* exports (100% Wine setupapi.spec closure) ---- */

static bool safe_probe_wstr(const WCHAR *p, std::string &out)
{
    out.clear();
    std::u16string w;
    if (!tt_peek_guest_wstr(p, w, true)) return false;
    if (w.empty()) return true;
    return tt_u16_to_utf8(w, out);
}

static bool safe_probe_astr(const char *p, std::string &out)
{
    out.clear();
    std::string a;
    if (!tt_peek_guest_astr(p, a, true)) return false;
    if (a.empty()) return true;
    std::u16string w;
    return tt_acp_to_u16(a, w) && tt_u16_to_utf8(w, out);
}

static WINAPI BOOL tt_SetupDiGetClassImageListExW(SP_CLASSIMAGELIST_DATA *data, const WCHAR *machine, void *reserved)
{
    if (reserved) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!data || !tt_mem_writable(data, sizeof(*data))) { tt_set_last_error(ERROR_INVALID_USER_BUFFER); return FALSE; }
    std::string mach;
    if (!safe_probe_wstr(machine, mach)) { tt_set_last_error(ERROR_INVALID_USER_BUFFER); return FALSE; }
    if (!is_local_machine(mach)) { tt_set_last_error(ERROR_INVALID_MACHINENAME); return FALSE; }
    return tt_SetupDiGetClassImageList(data);
}

static WINAPI BOOL tt_SetupDiGetClassImageListExA(SP_CLASSIMAGELIST_DATA *data, const char *machine, void *reserved)
{
    if (reserved) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!data || !tt_mem_writable(data, sizeof(*data))) { tt_set_last_error(ERROR_INVALID_USER_BUFFER); return FALSE; }
    std::string mach;
    if (!safe_probe_astr(machine, mach)) { tt_set_last_error(ERROR_INVALID_USER_BUFFER); return FALSE; }
    if (!is_local_machine(mach)) { tt_set_last_error(ERROR_INVALID_MACHINENAME); return FALSE; }
    return tt_SetupDiGetClassImageList(data);
}

static WINAPI BOOL tt_SetupDiInstallClassExW(HWND hwnd, const WCHAR *inf, DWORD flags, HANDLE queue,
                                             const GUID *iface_cls, void *res1, void *res2)
{
    if (res1 || res2) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (iface_cls && !tt_mem_readable(iface_cls, sizeof(*iface_cls))) {
        tt_set_last_error(ERROR_INVALID_USER_BUFFER);
        return FALSE;
    }
    if (!inf && !iface_cls) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (inf) {
        size_t len = 0;
        if (!tt_safe_cwcsnlen(inf, (size_t)INT_MAX, &len)) { tt_set_last_error(ERROR_INVALID_USER_BUFFER); return FALSE; }
        if (len == 0 && !iface_cls) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    }
    if (iface_cls) {
        GUID g = load_guid(iface_cls);
        std::string key_path = "SYSTEM\\CurrentControlSet\\Control\\DeviceClasses\\" + guid_str(g, false);
        HANDLE hk = NULL;
        LONG r = reg_open_or_create(HKEY_LOCAL_MACHINE_, key_path, 0x20006 /* KEY_WRITE */, false, &hk);
        if (r && !tt_elevated) {
            /* Non-elevated callers may still query/create when INF is absent; report access denied only if open failed */
            r = reg_open_or_create(HKEY_LOCAL_MACHINE_, key_path, 0x20019 /* KEY_READ */, true, &hk);
        }
        if (hk) ((reg_close_t)DEVENUM_CACHED_BUILTIN("advapi32", "RegCloseKey"))(hk);
        if (!inf || !*inf) {
            if (r) { tt_set_last_error((DWORD)r); return FALSE; }
            return TRUE;
        }
    }
    return tt_SetupDiInstallClassW(hwnd, inf, flags, queue);
}

static WINAPI BOOL tt_SetupDiInstallClassExA(HWND hwnd, const char *inf, DWORD flags, HANDLE queue,
                                             const GUID *iface_cls, void *res1, void *res2)
{
    if (res1 || res2) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (iface_cls && !tt_mem_readable(iface_cls, sizeof(*iface_cls))) {
        tt_set_last_error(ERROR_INVALID_USER_BUFFER);
        return FALSE;
    }
    if (!inf) return tt_SetupDiInstallClassExW(hwnd, NULL, flags, queue, iface_cls, NULL, NULL);
    std::string is;
    bool oom = false;
    if (!tt_peek_guest_astr(inf, is, false, &oom)) { tt_set_last_error(oom ? (DWORD)ERROR_NOT_ENOUGH_MEMORY : (DWORD)ERROR_INVALID_USER_BUFFER); return FALSE; }
    if (is.size() > (size_t)INT_MAX) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    WCHAR *wi = tt_acp2w(is.data(), (int)is.size());
    if (!wi) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    BOOL ok = tt_SetupDiInstallClassExW(hwnd, wi, flags, queue, iface_cls, NULL, NULL);
    free(wi);
    return ok;
}

static DriverEntry *lookup_driver_entry(DevSet *s, SP_DEVINFO_DATA *dev, const void *drv, bool wide)
{
    DriverState *ds = get_driver_state(s, dev);
    if (!ds) return nullptr;
    if (!drv || !tt_mem_readable(drv, 4)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    DWORD dcb = 0;
    memcpy(&dcb, drv, 4);
    if (!valid_drvinfo_cb(dcb, wide) || !tt_mem_readable(drv, dcb)) {
        tt_set_last_error(ERROR_INVALID_USER_BUFFER);
        return nullptr;
    }
    DWORD dtype = 0;
    ULONG_PTR res = 0;
    memcpy(&dtype, (const char *)drv + 4, 4);
    memcpy(&res, (const char *)drv + 8, sizeof(ULONG_PTR));
    if (dtype != SPDIT_CLASSDRIVER && dtype != SPDIT_COMPATDRIVER) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    auto &vec = (dtype == SPDIT_CLASSDRIVER) ? ds->class_drvs : ds->compat_drvs;
    if (res < 1 || res > vec.size()) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    return &vec[(size_t)res - 1];
}

static BOOL get_driver_install_params(HANDLE h, SP_DEVINFO_DATA *dev, const void *drv,
                                      SP_DRVINSTALL_PARAMS *params, bool wide)
{
    SetRef ref(h);
    if (!ref) return FALSE;
    if (!params || !tt_mem_writable(params, sizeof(*params))) {
        tt_set_last_error(ERROR_INVALID_USER_BUFFER);
        return FALSE;
    }
    DWORD cb = 0;
    memcpy(&cb, params, 4);
    if (cb != sizeof(*params)) {
        tt_set_last_error(ERROR_INVALID_USER_BUFFER);
        return FALSE;
    }
    DriverEntry *e = lookup_driver_entry(ref.get(), dev, drv, wide);
    if (!e) return FALSE;
    SP_DRVINSTALL_PARAMS out{};
    out.cbSize = sizeof(out);
    out.Rank = e->rank;
    out.Flags = e->flags;
    out.PrivateData = e->priv_data;
    out.Reserved = 0;
    memcpy(params, &out, sizeof(out));
    return TRUE;
}

static BOOL set_driver_install_params(HANDLE h, SP_DEVINFO_DATA *dev, const void *drv,
                                      const SP_DRVINSTALL_PARAMS *params, bool wide)
{
    SetRef ref(h);
    if (!ref) return FALSE;
    if (!params || !tt_mem_readable(params, sizeof(*params))) {
        tt_set_last_error(ERROR_INVALID_USER_BUFFER);
        return FALSE;
    }
    SP_DRVINSTALL_PARAMS in{};
    memcpy(&in, params, sizeof(in));
    if (in.cbSize != sizeof(in)) {
        tt_set_last_error(ERROR_INVALID_USER_BUFFER);
        return FALSE;
    }
    DriverEntry *e = lookup_driver_entry(ref.get(), dev, drv, wide);
    if (!e) return FALSE;
    e->rank = in.Rank;
    e->flags = in.Flags;
    e->priv_data = in.PrivateData;
    return TRUE;
}

static WINAPI BOOL tt_SetupDiGetDriverInstallParamsW(HANDLE h, SP_DEVINFO_DATA *dev, const void *drv, SP_DRVINSTALL_PARAMS *p)
{ return get_driver_install_params(h, dev, drv, p, true); }
static WINAPI BOOL tt_SetupDiGetDriverInstallParamsA(HANDLE h, SP_DEVINFO_DATA *dev, const void *drv, SP_DRVINSTALL_PARAMS *p)
{ return get_driver_install_params(h, dev, drv, p, false); }
static WINAPI BOOL tt_SetupDiSetDriverInstallParamsW(HANDLE h, SP_DEVINFO_DATA *dev, const void *drv, const SP_DRVINSTALL_PARAMS *p)
{ return set_driver_install_params(h, dev, drv, p, true); }
static WINAPI BOOL tt_SetupDiSetDriverInstallParamsA(HANDLE h, SP_DEVINFO_DATA *dev, const void *drv, const SP_DRVINSTALL_PARAMS *p)
{ return set_driver_install_params(h, dev, drv, p, false); }

static WINAPI BOOL tt_SetupDiChangeState(HANDLE h, SP_DEVINFO_DATA *dev)
{
    SetRef ref(h);
    if (!ref) return FALSE;
    int ni = devinfo_node(ref.get(), dev);
    if (ni < 0) return FALSE;
    const std::vector<uint8_t> *cp = nullptr;
    auto it = ref->dev_cls_params.find(ni);
    if (it != ref->dev_cls_params.end() && !it->second.empty()) cp = &it->second;
    else if (!ref->set_cls_params.empty()) cp = &ref->set_cls_params;
    if (!cp || cp->size() < sizeof(SP_PROPCHANGE_PARAMS)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    SP_PROPCHANGE_PARAMS p{};
    memcpy(&p, cp->data(), sizeof(p));
    if (p.ClassInstallHeader.cbSize != sizeof(SP_CLASSINSTALL_HEADER) ||
        p.ClassInstallHeader.InstallFunction != 0x12u /* DIF_PROPERTYCHANGE */) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (p.Scope != 1u /* DICS_FLAG_GLOBAL */ && p.Scope != 2u /* DICS_FLAG_CONFIGSPECIFIC */) {
        tt_set_last_error(ERROR_INVALID_FLAGS);
        return FALSE;
    }
    if (p.StateChange < 1u /* DICS_ENABLE */ || p.StateChange > 5u /* DICS_STOP */) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    {
        tt::SysvScopedLock l(nodes_lock);
        if (ni >= 0 && (size_t)ni < nodes.size()) {
            if (p.StateChange == 1u /* DICS_ENABLE */ || p.StateChange == 4u /* DICS_START */) {
                nodes[ni].disabled = false;
                nodes[ni].present = true;
            } else if (p.StateChange == 2u /* DICS_DISABLE */ || p.StateChange == 5u /* DICS_STOP */) {
                nodes[ni].disabled = true;
            }
        }
    }
    return TRUE;
}

static WINAPI BOOL tt_SetupDiUnremoveDevice(HANDLE h, SP_DEVINFO_DATA *dev)
{
    SetRef ref(h);
    if (!ref) return FALSE;
    int ni = devinfo_node(ref.get(), dev);
    if (ni < 0) return FALSE;
    const std::vector<uint8_t> *cp = nullptr;
    auto it = ref->dev_cls_params.find(ni);
    if (it != ref->dev_cls_params.end() && !it->second.empty()) cp = &it->second;
    else if (!ref->set_cls_params.empty()) cp = &ref->set_cls_params;
    if (cp && cp->size() >= sizeof(SP_CLASSINSTALL_HEADER)) {
        SP_CLASSINSTALL_HEADER hdr{};
        memcpy(&hdr, cp->data(), sizeof(hdr));
        if (hdr.InstallFunction != 0x16u /* DIF_UNREMOVE */) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        if (cp->size() >= sizeof(SP_UNREMOVEDEVICE_PARAMS)) {
            SP_UNREMOVEDEVICE_PARAMS up{};
            memcpy(&up, cp->data(), sizeof(up));
            if (up.Scope != 2u /* DI_UNREMOVEDEVICE_CONFIGSPECIFIC */ && up.Scope != 1u) {
                tt_set_last_error(ERROR_INVALID_FLAGS);
                return FALSE;
            }
        }
    }
    {
        tt::SysvScopedLock l(nodes_lock);
        if (ni >= 0 && (size_t)ni < nodes.size()) {
            nodes[ni].removed = false;
            nodes[ni].disabled = false;
            nodes[ni].present = true;
        }
    }
    return TRUE;
}

static WINAPI BOOL tt_SetupDiMoveDuplicateDevice(HANDLE h, SP_DEVINFO_DATA *dev)
{
    SetRef ref(h);
    if (!ref) return FALSE;
    int ni = devinfo_node(ref.get(), dev);
    if (ni < 0) return FALSE;
    const std::vector<uint8_t> *cp = nullptr;
    auto it = ref->dev_cls_params.find(ni);
    if (it != ref->dev_cls_params.end() && !it->second.empty()) cp = &it->second;
    else if (!ref->set_cls_params.empty()) cp = &ref->set_cls_params;
    if (cp && cp->size() >= sizeof(SP_CLASSINSTALL_HEADER)) {
        SP_CLASSINSTALL_HEADER hdr{};
        memcpy(&hdr, cp->data(), sizeof(hdr));
        if (hdr.InstallFunction != 0x0Eu /* DIF_MOVEDEVICE */) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        if (cp->size() < sizeof(SP_MOVEDEV_PARAMS)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
    }
    return TRUE;
}

static WINAPI BOOL tt_SetupDiCancelDriverInfoSearch(HANDLE h)
{
    SetRef ref(h);
    if (!ref) return FALSE;
    ref->cancel_driver_search = true;
    return TRUE;
}

static WINAPI BOOL tt_SetupDiAskForOEMDisk(HANDLE h, SP_DEVINFO_DATA *dev)
{
    SetRef ref(h);
    if (!ref) return FALSE;
    if (dev && devinfo_node(ref.get(), dev) < 0) return FALSE;
    tt_set_last_error(1223 /* ERROR_CANCELLED */);
    return FALSE;
}

static WINAPI BOOL tt_SetupDiSelectOEMDrv(HWND hwnd, HANDLE h, SP_DEVINFO_DATA *dev)
{
    (void)hwnd;
    SetRef ref(h);
    if (!ref) return FALSE;
    if (dev && devinfo_node(ref.get(), dev) < 0) return FALSE;
    tt_set_last_error(1223 /* ERROR_CANCELLED */);
    return FALSE;
}

static WINAPI BOOL tt_SetupDiSelectDevice(HANDLE h, SP_DEVINFO_DATA *dev)
{
    SetRef ref(h);
    if (!ref) return FALSE;
    if (dev && devinfo_node(ref.get(), dev) < 0) return FALSE;
    DriverState *ds = get_driver_state(ref.get(), dev);
    if (ds && ds->sel_type != SPDIT_NODRIVER) return TRUE;
    if (ds && !ds->compat_drvs.empty()) {
        ds->sel_type = SPDIT_COMPATDRIVER;
        ds->sel_idx = 0;
        return TRUE;
    }
    if (ds && !ds->class_drvs.empty()) {
        ds->sel_type = SPDIT_CLASSDRIVER;
        ds->sel_idx = 0;
        return TRUE;
    }
    tt_set_last_error(1223 /* ERROR_CANCELLED */);
    return FALSE;
}

static std::vector<DWORD> enum_hw_profiles(DWORD *active_out)
{
    std::vector<DWORD> profs;
    DWORD active = 1;
    typedef LONG (WINAPI *reg_enum_t)(HANDLE, DWORD, WCHAR *, DWORD *, DWORD *, WCHAR *, DWORD *, void *);
    auto renum = (reg_enum_t)DEVENUM_CACHED_BUILTIN("advapi32", "RegEnumKeyExW");
    auto rclose = (reg_close_t)DEVENUM_CACHED_BUILTIN("advapi32", "RegCloseKey");
    HANDLE hk = NULL;
    if (!reg_open_or_create(HKEY_LOCAL_MACHINE_, "SYSTEM\\CurrentControlSet\\Control\\IDConfigDB",
                            0x20019 /* KEY_READ */, true, &hk) && hk) {
        DWORD type = 0, val = 1, sz = sizeof(val);
        typedef LONG (WINAPI *rqv_t)(HANDLE, const WCHAR *, DWORD *, DWORD *, BYTE *, DWORD *);
        auto rqv = (rqv_t)DEVENUM_CACHED_BUILTIN("advapi32", "RegQueryValueExW");
        static const WCHAR cc_name[] = { 'C','u','r','r','e','n','t','C','o','n','f','i','g',0 };
        if (rqv && !rqv(hk, cc_name, NULL, &type, (BYTE *)&val, &sz) && type == 4 && val != 0)
            active = val;
        if (rclose) rclose(hk);
    }
    HANDLE hprofs = NULL;
    if (renum && !reg_open_or_create(HKEY_LOCAL_MACHINE_,
                                     "SYSTEM\\CurrentControlSet\\Control\\IDConfigDB\\Hardware Profiles",
                                     0x20019 /* KEY_READ */, true, &hprofs) && hprofs) {
        for (DWORD idx = 0; idx < 1024; idx++) {
            WCHAR name[64]{};
            DWORD nlen = 64;
            if (renum(hprofs, idx, name, &nlen, NULL, NULL, NULL, NULL) != 0) break;
            std::string s = w2s(name);
            char *endp = nullptr;
            unsigned long long v = strtoull(s.c_str(), &endp, 10);
            if (endp && *endp == 0 && v > 0 && v <= 0xFFFFu)
                profs.push_back((DWORD)v);
        }
        if (rclose) rclose(hprofs);
    }
    if (profs.empty()) profs.push_back(active);
    std::sort(profs.begin(), profs.end());
    profs.erase(std::unique(profs.begin(), profs.end()), profs.end());
    if (active_out) *active_out = active;
    return profs;
}

static BOOL hw_profile_list_impl(DWORD *list, DWORD list_size, DWORD *req, DWORD *active_idx,
                                 const std::string &machine, void *reserved)
{
    if (reserved) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!is_local_machine(machine)) { tt_set_last_error(ERROR_INVALID_MACHINENAME); return FALSE; }
    if (!req || !tt_mem_writable(req, sizeof(*req))) {
        tt_set_last_error(ERROR_INVALID_USER_BUFFER);
        return FALSE;
    }
    if (active_idx && !tt_mem_writable(active_idx, sizeof(*active_idx))) {
        tt_set_last_error(ERROR_INVALID_USER_BUFFER);
        return FALSE;
    }
    if (list_size > 0) {
        if (list_size > UINT32_MAX / sizeof(DWORD) || !list || !tt_mem_writable(list, (size_t)list_size * sizeof(DWORD))) {
            tt_set_last_error(ERROR_INVALID_USER_BUFFER);
            return FALSE;
        }
    }
    DWORD active = 1;
    std::vector<DWORD> profs = enum_hw_profiles(&active);
    *req = (DWORD)profs.size();
    if (active_idx) {
        DWORD ai = 0;
        for (size_t i = 0; i < profs.size(); i++) {
            if (profs[i] == active) { ai = (DWORD)i; break; }
        }
        *active_idx = ai;
    }
    if (!list || list_size < (DWORD)profs.size()) {
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    for (size_t i = 0; i < profs.size(); i++) list[i] = profs[i];
    return TRUE;
}

static WINAPI BOOL tt_SetupDiGetHwProfileListExW(DWORD *list, DWORD list_size, DWORD *req, DWORD *active_idx,
                                                 const WCHAR *machine, void *reserved)
{
    std::string mach;
    if (!safe_probe_wstr(machine, mach)) { tt_set_last_error(ERROR_INVALID_USER_BUFFER); return FALSE; }
    return hw_profile_list_impl(list, list_size, req, active_idx, mach, reserved);
}

static WINAPI BOOL tt_SetupDiGetHwProfileListExA(DWORD *list, DWORD list_size, DWORD *req, DWORD *active_idx,
                                                 const char *machine, void *reserved)
{
    std::string mach;
    if (!safe_probe_astr(machine, mach)) { tt_set_last_error(ERROR_INVALID_USER_BUFFER); return FALSE; }
    return hw_profile_list_impl(list, list_size, req, active_idx, mach, reserved);
}

static WINAPI BOOL tt_SetupDiGetHwProfileList(DWORD *list, DWORD list_size, DWORD *req, DWORD *active_idx)
{
    return hw_profile_list_impl(list, list_size, req, active_idx, "", NULL);
}

static BOOL hw_profile_friendly_name_impl(DWORD prof, void *buf, DWORD buf_size, DWORD *req,
                                          const std::string &machine, void *reserved, bool wide)
{
    if (reserved) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!is_local_machine(machine)) { tt_set_last_error(ERROR_INVALID_MACHINENAME); return FALSE; }
    if (req && !tt_mem_writable(req, sizeof(*req))) {
        tt_set_last_error(ERROR_INVALID_USER_BUFFER);
        return FALSE;
    }
    const size_t unit = wide ? sizeof(WCHAR) : sizeof(char);
    if (buf_size > 0) {
        if (buf_size > UINT32_MAX / unit || !buf || !tt_mem_writable(buf, (size_t)buf_size * unit)) {
            tt_set_last_error(ERROR_INVALID_USER_BUFFER);
            return FALSE;
        }
    }
    DWORD active = 1;
    std::vector<DWORD> profs = enum_hw_profiles(&active);
    DWORD target = (prof == 0) ? active : prof;
    if (std::find(profs.begin(), profs.end(), target) == profs.end()) {
        tt_set_last_error(0xE000020Du /* ERROR_NO_SUCH_HWPROFILE */);
        return FALSE;
    }
    std::string friendly = "Profile " + std::to_string(target);
    char key_path[128];
    snprintf(key_path, sizeof(key_path), "SYSTEM\\CurrentControlSet\\Control\\IDConfigDB\\Hardware Profiles\\%04u",
             (unsigned)target);
    HANDLE hk = NULL;
    if (!reg_open_or_create(HKEY_LOCAL_MACHINE_, key_path, 0x20019 /* KEY_READ */, true, &hk) && hk) {
        typedef LONG (WINAPI *rqv_t)(HANDLE, const WCHAR *, DWORD *, DWORD *, BYTE *, DWORD *);
        auto rqv = (rqv_t)DEVENUM_CACHED_BUILTIN("advapi32", "RegQueryValueExW");
        auto rclose = (reg_close_t)DEVENUM_CACHED_BUILTIN("advapi32", "RegCloseKey");
        static const WCHAR fn_name[] = { 'F','r','i','e','n','d','l','y','N','a','m','e',0 };
        if (rqv) {
            std::vector<WCHAR> val;
            size_t cap = 260;
            for (;;) {
                if (!tt::try_vec_grow(val, cap)) break;
                val.assign(cap, 0);
                DWORD type = 0, sz = (DWORD)((cap - 1) * sizeof(WCHAR));
                LONG rc = rqv(hk, fn_name, NULL, &type, (BYTE *)val.data(), &sz);
                if (rc == 0 && (type == 1 || type == 2) && sz >= 2) {
                    std::string s = w2s(val.data());
                    if (!s.empty()) friendly = s;
                    break;
                }
                if (rc != 234 /* ERROR_MORE_DATA */) break;
                size_t need = (size_t)(sz / sizeof(WCHAR)) + 2u;
                if (need <= cap) need = cap * 2u;
                cap = need;
            }
        }
        if (rclose) rclose(hk);
    }
    DWORD need = wide ? put_w(friendly, NULL, 0) : put_a(friendly, NULL, 0);
    if (req) *req = need;
    if (!buf || buf_size < need) {
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    if (wide) put_w(friendly, (WCHAR *)buf, buf_size);
    else put_a(friendly, (char *)buf, buf_size);
    return TRUE;
}

static WINAPI BOOL tt_SetupDiGetHwProfileFriendlyNameExW(DWORD prof, WCHAR *buf, DWORD sz, DWORD *req,
                                                         const WCHAR *machine, void *reserved)
{
    std::string mach;
    if (!safe_probe_wstr(machine, mach)) { tt_set_last_error(ERROR_INVALID_USER_BUFFER); return FALSE; }
    return hw_profile_friendly_name_impl(prof, buf, sz, req, mach, reserved, true);
}

static WINAPI BOOL tt_SetupDiGetHwProfileFriendlyNameExA(DWORD prof, char *buf, DWORD sz, DWORD *req,
                                                         const char *machine, void *reserved)
{
    std::string mach;
    if (!safe_probe_astr(machine, mach)) { tt_set_last_error(ERROR_INVALID_USER_BUFFER); return FALSE; }
    return hw_profile_friendly_name_impl(prof, buf, sz, req, mach, reserved, false);
}

static WINAPI BOOL tt_SetupDiGetHwProfileFriendlyNameW(DWORD prof, WCHAR *buf, DWORD sz, DWORD *req)
{
    return hw_profile_friendly_name_impl(prof, buf, sz, req, "", NULL, true);
}

static WINAPI BOOL tt_SetupDiGetHwProfileFriendlyNameA(DWORD prof, char *buf, DWORD sz, DWORD *req)
{
    return hw_profile_friendly_name_impl(prof, buf, sz, req, "", NULL, false);
}

static BOOL get_class_dev_prop_sheets_impl(HANDLE h, SP_DEVINFO_DATA *dev, void *psh,
                                           DWORD list_size, DWORD *req, DWORD sheet_type)
{
    SetRef ref(h);
    if (!ref) return FALSE;
    if (dev && devinfo_node(ref.get(), dev) < 0) return FALSE;
    if (!psh || !tt_mem_readable(psh, sizeof(DWORD))) {
        tt_set_last_error(ERROR_INVALID_USER_BUFFER);
        return FALSE;
    }
    DWORD cb = 0;
    memcpy(&cb, psh, sizeof(cb));
    constexpr DWORD min_psh = sizeof(void *) == 8 ? 72u : 40u;
    if (cb < min_psh || !tt_mem_readable(psh, cb)) {
        tt_set_last_error(ERROR_INVALID_USER_BUFFER);
        return FALSE;
    }
    if (sheet_type < 1u || sheet_type > 4u) {
        tt_set_last_error(ERROR_INVALID_FLAGS);
        return FALSE;
    }
    if (req) {
        if (!tt_mem_writable(req, sizeof(*req))) {
            tt_set_last_error(ERROR_INVALID_USER_BUFFER);
            return FALSE;
        }
        *req = 0;
    }
    (void)list_size;
    return TRUE;
}

static WINAPI BOOL tt_SetupDiGetClassDevPropertySheetsW(HANDLE h, SP_DEVINFO_DATA *dev, void *psh,
                                                        DWORD list_size, DWORD *req, DWORD sheet_type)
{
    return get_class_dev_prop_sheets_impl(h, dev, psh, list_size, req, sheet_type);
}

static WINAPI BOOL tt_SetupDiGetClassDevPropertySheetsA(HANDLE h, SP_DEVINFO_DATA *dev, void *psh,
                                                        DWORD list_size, DWORD *req, DWORD sheet_type)
{
    return get_class_dev_prop_sheets_impl(h, dev, psh, list_size, req, sheet_type);
}

static WINAPI HANDLE tt_SetupDiGetWizardPage(HANDLE h, SP_DEVINFO_DATA *dev, SP_INSTALLWIZARD_DATA *wiz,
                                             DWORD page_type, DWORD flags)
{
    (void)flags;
    SetRef ref(h);
    if (!ref) return NULL;
    if (dev && devinfo_node(ref.get(), dev) < 0) return NULL;
    if (!wiz || !tt_mem_readable(wiz, sizeof(SP_INSTALLWIZARD_DATA))) {
        tt_set_last_error(ERROR_INVALID_USER_BUFFER);
        return NULL;
    }
    SP_INSTALLWIZARD_DATA copy{};
    memcpy(&copy, wiz, sizeof(copy));
    if (copy.ClassInstallHeader.cbSize != sizeof(SP_CLASSINSTALL_HEADER) || page_type != 1u /* SPWPT_SELECTDEVICE */) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return NULL;
    }
    tt_set_last_error(120 /* ERROR_CALL_NOT_IMPLEMENTED */);
    return NULL;
}

static WINAPI BOOL tt_ExtensionPropSheetPageProc(void *req_ptr, void *add_page_fn, LPARAM lparam)
{
    (void)lparam;
    if (!req_ptr || !tt_mem_readable(req_ptr, sizeof(SP_PROPSHEETPAGE_REQUEST)) || !add_page_fn) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    SP_PROPSHEETPAGE_REQUEST req{};
    memcpy(&req, req_ptr, sizeof(req));
    if (req.cbSize != sizeof(req)) {
        tt_set_last_error(ERROR_INVALID_USER_BUFFER);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_ShouldDeviceBeExcluded(ULONG_PTR reserved, HANDLE h, SP_DEVINFO_DATA *dev)
{
    (void)reserved;
    SetRef ref(h);
    if (!ref) return FALSE;
    int ni = devinfo_node(ref.get(), dev);
    if (ni < 0) return FALSE;
    return FALSE;
}

/* ================================================================== cfgmgr32 */

/* hMachine of the _Ex functions: only NULL, the local machine (CM_Connect_Machine gives NULL for it). Windows 8 removed
 * remote access, so another value is refused (bug: it was ignored and the local tree answered) */
#define CM_LOCAL_ONLY(m) do { if (m) return CR_ACCESS_DENIED; } while (0)

static CONFIGRET map_win32_to_cr(DWORD err)
{
    switch (err) {
    case 0: return CR_SUCCESS;
    case ERROR_INVALID_PARAMETER: return CR_INVALID_DATA;
    case ERROR_INVALID_USER_BUFFER: return CR_INVALID_POINTER;
    case ERROR_INVALID_REG_PROPERTY: return CR_INVALID_PROPERTY;
    case ERROR_INVALID_DATA: return CR_NO_SUCH_VALUE;
    case ERROR_INSUFFICIENT_BUFFER: return CR_BUFFER_SMALL;
    case ERROR_ACCESS_DENIED: return CR_ACCESS_DENIED;
    case ERROR_INVALID_CLASS: case ERROR_KEY_DOES_NOT_EXIST: case 2 /* ERROR_FILE_NOT_FOUND */: return CR_NO_SUCH_REGISTRY_KEY;
    case ERROR_NO_SUCH_DEVINST: return CR_NO_SUCH_DEVNODE;
    default: return CR_REGISTRY_ERROR;
    }
}
static WINAPI WORD tt_CM_Get_Version(void) { return 0x0400; }
static WINAPI WORD tt_CM_Get_Version_Ex(HANDLE m) { return m ? 0 : 0x0400; }
static WINAPI DWORD tt_CMP_WaitNoPendingInstallEvents(DWORD timeout)
{
    if (__atomic_load_n(&pending_installs, __ATOMIC_ACQUIRE) == 0) return 0 /* WAIT_OBJECT_0 */;
    tt::SysvScopedLock l(install_lock);
    if (__atomic_load_n(&pending_installs, __ATOMIC_ACQUIRE) == 0) return 0;
    if (timeout == 0) return 258 /* WAIT_TIMEOUT */;
    if (timeout == 0xFFFFFFFFu /* INFINITE */) {
        while (__atomic_load_n(&pending_installs, __ATOMIC_ACQUIRE) > 0) {
            if (tt_process_only_exiter()) return 258u /* WAIT_TIMEOUT */;
            tt_cond_wait_look(&install_cond, &install_lock);
        }
        return 0;
    }
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    int64_t now_ns = (int64_t)ts.tv_sec * 1000000000LL + ts.tv_nsec;
    int64_t add_ns = (int64_t)timeout * 1000000LL;
    int64_t deadline_ns = (now_ns <= INT64_MAX - add_ns) ? (now_ns + add_ns) : INT64_MAX;
    while (__atomic_load_n(&pending_installs, __ATOMIC_ACQUIRE) > 0) {
        if (!tt_cond_wait_look(&install_cond, &install_lock, deadline_ns))
            return __atomic_load_n(&pending_installs, __ATOMIC_ACQUIRE) == 0 ? 0u : 258u /* WAIT_TIMEOUT */;
    }
    return 0;
}

static CONFIGRET locate(DWORD *dn, const std::string &id, DWORD flags)
{
    if (!dn || !tt_mem_writable(dn, sizeof *dn)) return CR_INVALID_POINTER;
    if (flags & ~7u) return CR_INVALID_FLAG;
    *dn = 0;
    if (id.empty()) { sync_nodes(); *dn = 1; return CR_SUCCESS; }
    /* hidapi locates every device it enumerates: rescan only for an unknown ID */
    int ni = find_id(id.c_str());
    if (ni < 0) { sync_nodes(); ni = find_id(id.c_str()); }
    if (ni < 0) return valid_devinst_id(id) ? CR_NO_SUCH_DEVNODE : CR_INVALID_DEVICE_ID;   /* not "enumerator\\device\\instance" */
    Node nd = node_copy(ni);
    if (!nd.registered) return CR_NO_SUCH_DEVNODE;
    if (!(flags & 1 /* CM_LOCATE_DEVNODE_PHANTOM */) && !nd.present) return CR_NO_SUCH_DEVNODE;
    *dn = devinst_of(ni);
    return CR_SUCCESS;
}
static WINAPI CONFIGRET tt_CM_Locate_DevNodeW(DWORD *dn, const WCHAR *id, ULONG f) { std::string s; if (!safe_probe_opt_wstr(id, s)) return CR_INVALID_POINTER; return locate(dn, s, f); }
static WINAPI CONFIGRET tt_CM_Locate_DevNodeA(DWORD *dn, const char *id, ULONG f) { std::string s; if (!safe_probe_opt_astr(id, s)) return CR_INVALID_POINTER; return locate(dn, s, f); }
static WINAPI CONFIGRET tt_CM_Locate_DevNode_ExW(DWORD *dn, const WCHAR *id, ULONG f, HANDLE m) { CM_LOCAL_ONLY(m); std::string s; if (!safe_probe_opt_wstr(id, s)) return CR_INVALID_POINTER; return locate(dn, s, f); }
static WINAPI CONFIGRET tt_CM_Locate_DevNode_ExA(DWORD *dn, const char *id, ULONG f, HANDLE m) { CM_LOCAL_ONLY(m); std::string s; if (!safe_probe_opt_astr(id, s)) return CR_INVALID_POINTER; return locate(dn, s, f); }

static CONFIGRET create_devnode(DWORD *dn, const std::string &id_in, DWORD parent, ULONG flags, HANDLE m)
{
    CM_LOCAL_ONLY(m);
    if (!dn || !tt_mem_writable(dn, sizeof *dn)) return CR_INVALID_POINTER;
    *dn = 0;
    if (id_in.empty()) return CR_INVALID_DEVICE_ID;
    if (flags & ~0xFu) return CR_INVALID_FLAG;
    if (flags & 4 /* CM_CREATE_DEVNODE_GENERATE_ID */) {
        if (!valid_gen_id_name(id_in)) return CR_INVALID_DEVICE_ID;
    } else {
        if (!valid_devinst_id(id_in)) return CR_INVALID_DEVICE_ID;
    }
    sync_nodes();
    DWORD out_dn = 0;
    {
        tt::SysvScopedLock l(nodes_lock);
        int pni = node_of_locked(parent);
        if (pni < 0) return CR_INVALID_DEVNODE;
        std::string id;
        if (flags & 4 /* CM_CREATE_DEVNODE_GENERATE_ID */) {
            for (int idx = 0; idx < 10000; idx++) {
                std::string cand = fmt("ROOT\\%s\\%04d", id_in.c_str(), idx);
                if (find_id_locked(cand.c_str()) < 0) { id = cand; break; }
            }
            if (id.empty()) return CR_ALREADY_SUCH_DEVNODE;
        } else {
            if (find_id_locked(id_in.c_str()) >= 0) return CR_ALREADY_SUCH_DEVNODE;
            id = id_in;
        }
        if (!tt::try_vec_grow(nodes, nodes.size() + 1u)) return CR_OUT_OF_MEMORY;
        Node nd{ id, pni, K_CUSTOM, -1, -1, !(flags & 2 /* CM_CREATE_DEVNODE_PHANTOM */), true, nullptr, nullptr, nullptr, GUID_SYSTEM, "", true };
        nodes.push_back(std::move(nd));
        out_dn = devinst_of_locked((int)nodes.size() - 1);
    }
    *dn = out_dn;
    return CR_SUCCESS;
}
static WINAPI CONFIGRET tt_CM_Create_DevNode_ExW(DWORD *dn, const WCHAR *id, DWORD p, ULONG f, HANDLE m) { if (!id) { if (dn && tt_mem_writable(dn, sizeof *dn)) *dn = 0; return CR_INVALID_POINTER; } std::string s; if (!safe_probe_wstr(id, s)) return CR_INVALID_POINTER; return create_devnode(dn, s, p, f, m); }
static WINAPI CONFIGRET tt_CM_Create_DevNode_ExA(DWORD *dn, const char *id, DWORD p, ULONG f, HANDLE m) { if (!id) { if (dn && tt_mem_writable(dn, sizeof *dn)) *dn = 0; return CR_INVALID_POINTER; } std::string s; if (!safe_probe_astr(id, s)) return CR_INVALID_POINTER; return create_devnode(dn, s, p, f, m); }
static WINAPI CONFIGRET tt_CM_Create_DevNodeW(DWORD *dn, const WCHAR *id, DWORD p, ULONG f) { return tt_CM_Create_DevNode_ExW(dn, id, p, f, NULL); }
static WINAPI CONFIGRET tt_CM_Create_DevNodeA(DWORD *dn, const char *id, DWORD p, ULONG f) { return tt_CM_Create_DevNode_ExA(dn, id, p, f, NULL); }

static WINAPI CONFIGRET tt_CM_Get_Parent(DWORD *out, DWORD dn, ULONG flags)
{
    if (!out || !tt_mem_writable(out, sizeof *out)) return CR_INVALID_POINTER;
    *out = 0;
    if (flags) return CR_INVALID_FLAG;
    int ni = node_of(dn);
    if (ni < 0) return CR_INVALID_DEVNODE;
    Node n = node_copy(ni);
    if (n.parent < 0) return CR_NO_SUCH_DEVNODE;
    *out = devinst_of(n.parent);
    return CR_SUCCESS;
}
static CONFIGRET related(DWORD *out, DWORD dn, ULONG flags, bool child)
{
    if (!out || !tt_mem_writable(out, sizeof *out)) return CR_INVALID_POINTER;
    *out = 0;
    if (flags) return CR_INVALID_FLAG;
    int ni = node_of(dn);
    if (ni < 0) return CR_INVALID_DEVNODE;
    Node me = node_copy(ni);
    DWORD found = 0;
    {
        tt::SysvScopedLock l(nodes_lock);
        for (size_t i = child ? 0 : (size_t)ni + 1; i < nodes.size(); i++)
            if (nodes[i].registered && nodes[i].present && (int)i != ni && nodes[i].parent == (child ? ni : me.parent)) { found = devinst_of_locked((int)i); break; }
    }
    if (!found) return CR_NO_SUCH_DEVNODE;
    *out = found;
    return CR_SUCCESS;
}
static WINAPI CONFIGRET tt_CM_Get_Child(DWORD *out, DWORD dn, ULONG f) { return related(out, dn, f, true); }
static WINAPI CONFIGRET tt_CM_Get_Sibling(DWORD *out, DWORD dn, ULONG f) { return related(out, dn, f, false); }
static WINAPI CONFIGRET tt_CM_Get_Parent_Ex(DWORD *out, DWORD dn, ULONG f, HANDLE m) { CM_LOCAL_ONLY(m); return tt_CM_Get_Parent(out, dn, f); }
static WINAPI CONFIGRET tt_CM_Get_Child_Ex(DWORD *out, DWORD dn, ULONG f, HANDLE m) { CM_LOCAL_ONLY(m); return related(out, dn, f, true); }
static WINAPI CONFIGRET tt_CM_Get_Sibling_Ex(DWORD *out, DWORD dn, ULONG f, HANDLE m) { CM_LOCAL_ONLY(m); return related(out, dn, f, false); }
static WINAPI CONFIGRET tt_CM_Get_Depth_Ex(ULONG *depth, DWORD dn, ULONG flags, HANDLE m)
{
    CM_LOCAL_ONLY(m);
    if (!depth || !tt_mem_writable(depth, sizeof *depth)) return CR_INVALID_POINTER;
    *depth = 0;
    if (flags) return CR_INVALID_FLAG;
    ULONG d = 0;
    {
        tt::ScopedLock l(nodes_lock);
        int cur = node_of_locked(dn);
        if (cur < 0) return CR_INVALID_DEVNODE;
        while (cur >= 0 && (size_t)cur < nodes.size() && nodes[cur].parent >= 0 && d < nodes.size()) {
            cur = nodes[cur].parent;
            d++;
        }
    }
    *depth = d;
    return CR_SUCCESS;
}
static WINAPI CONFIGRET tt_CM_Get_Depth(ULONG *depth, DWORD dn, ULONG flags) { return tt_CM_Get_Depth_Ex(depth, dn, flags, NULL); }

static CONFIGRET device_id(DWORD dn, void *buf, ULONG len, ULONG flags, bool wide)
{
    if (!buf || !len) return CR_INVALID_POINTER;
    if (flags) return CR_INVALID_FLAG;
    int ni = node_of(dn);
    if (ni < 0) return CR_INVALID_DEVNODE;
    std::string id = node_copy(ni).id;
    for (char &ch : id) if ((unsigned char)ch < 128) ch = (char)toupper((unsigned char)ch);
    /* the ID fills the buffer; W truncates and returns CR_SUCCESS if chars <= len, A requires room for NUL */
    if (wide) {
        DWORD need = put_w(id, NULL, 0);
        std::vector<WCHAR> w(need);
        put_w(id, w.data(), need);
        size_t chars = need - 1, n = std::min<size_t>(chars, len);
        size_t wr_chars = n < len ? (n + 1) : n;
        if (wr_chars && !tt_mem_writable(buf, wr_chars * 2)) return CR_INVALID_POINTER;
        if (n) memcpy(buf, w.data(), n * 2);
        if (n < len) { WCHAR z = 0; memcpy((char *)buf + n * 2, &z, 2); }
        return chars > len ? CR_BUFFER_SMALL : CR_SUCCESS;
    }
    DWORD need = put_a(id, NULL, 0);
    std::vector<char> a(need);
    put_a(id, a.data(), need);
    size_t chars = need - 1, n = std::min<size_t>(chars, len);
    size_t wr_bytes = n < len ? (n + 1) : n;
    if (wr_bytes && !tt_mem_writable(buf, wr_bytes)) return CR_INVALID_POINTER;
    if (n) memcpy(buf, a.data(), n);
    if (n < len) ((char *)buf)[n] = 0;
    return need > len ? CR_BUFFER_SMALL : CR_SUCCESS;
}
static WINAPI CONFIGRET tt_CM_Get_Device_IDW(DWORD dn, WCHAR *b, ULONG n, ULONG f) { return device_id(dn, b, n, f, true); }
static WINAPI CONFIGRET tt_CM_Get_Device_IDA(DWORD dn, char *b, ULONG n, ULONG f) { return device_id(dn, b, n, f, false); }
static WINAPI CONFIGRET tt_CM_Get_Device_ID_ExW(DWORD dn, WCHAR *b, ULONG n, ULONG f, HANDLE m) { CM_LOCAL_ONLY(m); return device_id(dn, b, n, f, true); }
static WINAPI CONFIGRET tt_CM_Get_Device_ID_ExA(DWORD dn, char *b, ULONG n, ULONG f, HANDLE m) { CM_LOCAL_ONLY(m); return device_id(dn, b, n, f, false); }
static WINAPI CONFIGRET tt_CM_Get_Device_ID_Size(ULONG *len, DWORD dn, ULONG flags)
{
    if (!len || !tt_mem_writable(len, sizeof *len)) return CR_INVALID_POINTER;
    *len = 0;
    if (flags) return CR_INVALID_FLAG;
    int ni = node_of(dn);
    if (ni < 0) return CR_INVALID_DEVNODE;
    *len = put_w(node_copy(ni).id, NULL, 0) - 1;
    return CR_SUCCESS;
}
static WINAPI CONFIGRET tt_CM_Get_Device_ID_Size_Ex(ULONG *len, DWORD dn, ULONG f, HANDLE m) { CM_LOCAL_ONLY(m); return tt_CM_Get_Device_ID_Size(len, dn, f); }

/* device ID lists: registered devices (present-only when CM_GETIDLIST_FILTER_PRESENT is set),
 * optionally filtered by enumerator / service / class */
static bool valid_id_list_flags(ULONG flags)
{
    return (flags & ~0x100003FFu /* CM_GETIDLIST_FILTER_BITS */) == 0;
}
static bool has_two_backslashes(const std::string &s)
{
    size_t s1 = s.find('\\');
    return s1 != std::string::npos && s.find('\\', s1 + 1) != std::string::npos;
}
static std::vector<std::string> id_list_vec(const std::string &filter, ULONG flags)
{
    sync_nodes();
    std::vector<Node> snap;
    {
        tt::SysvScopedLock l(nodes_lock);
        if (tt::try_vec_grow(snap, nodes.size())) {
            for (const auto &nd : nodes) {
                if (!tt::try_alloc_probe(nd.id.size() + nd.custom_desc.size() + 64u)) break;
                snap.push_back(nd);
            }
        }
    }
    std::vector<std::string> out;
    for (const auto &n : snap) {
        if (!n.registered || n.removed) continue;
        if ((flags & 0x100u /* CM_GETIDLIST_FILTER_PRESENT */) && !n.present) continue;
        if ((flags & 1u /* FILTER_ENUMERATOR */) && !enum_match(n, filter)) continue;
        if (flags & 2u /* FILTER_SERVICE */) {
            Info info; node_info(n, info);
            if (strcasecmp(info.service.c_str(), filter.c_str())) continue;
        }
        if (flags & 0x200u /* FILTER_CLASS */) {
            Info info; node_info(n, info);
            if (strcasecmp(guid_str(info.cls).c_str(), filter.c_str())) continue;
        }
        out.push_back(n.id);
    }
    return out;
}
static std::vector<WCHAR> multi_sz_w(const std::vector<std::string> &items)
{
    std::vector<WCHAR> out;
    for (const auto &s : items) {
        DWORD n = put_w(s, NULL, 0);
        size_t off = out.size();
        out.resize(off + n);
        put_w(s, out.data() + off, n);
    }
    out.push_back(0);
    return out;
}
static std::vector<char> multi_sz_a(const std::vector<std::string> &items)
{
    std::vector<char> out;
    for (const auto &s : items) {
        DWORD n = put_a(s, NULL, 0);
        size_t off = out.size();
        out.resize(off + n);
        put_a(s, out.data() + off, n);
    }
    out.push_back(0);
    return out;
}
static CONFIGRET dev_id_list_size(ULONG *len, const std::string *filter, ULONG flags, HANDLE m, bool wide)
{
    CM_LOCAL_ONLY(m);
    if (!len || !tt_mem_writable(len, sizeof *len)) return CR_INVALID_POINTER;
    *len = 0;
    if (!valid_id_list_flags(flags)) return CR_INVALID_FLAG;
    if (flags & 0xBCu /* EJECT|REMOVAL|POWER|BUS|TRANSPORT RELATIONS */) return CR_NO_SUCH_VALUE;
    if (flags & (1u | 2u | 0x200u)) {
        if (!filter) return CR_INVALID_POINTER;
        if ((flags & 1u) && (filter->empty() || has_two_backslashes(*filter))) return CR_NO_SUCH_VALUE;
        if (flags & 0x200u) {
            GUID cg{};
            if (!parse_guid(*filter, cg)) return CR_INVALID_DATA;
        }
    }
    auto items = id_list_vec(filter ? *filter : std::string(), flags);
    *len = wide ? (ULONG)multi_sz_w(items).size() : (ULONG)multi_sz_a(items).size();
    return CR_SUCCESS;
}
static CONFIGRET dev_id_list(const std::string *filter, void *buf, ULONG len, ULONG flags, HANDLE m, bool wide)
{
    CM_LOCAL_ONLY(m);
    if (!buf || !len) return CR_INVALID_POINTER;
    if (!valid_id_list_flags(flags)) return CR_INVALID_FLAG;
    if (flags & 0xBCu /* EJECT|REMOVAL|POWER|BUS|TRANSPORT RELATIONS */) return CR_NO_SUCH_VALUE;
    if (flags & (1u | 2u | 0x200u)) {
        if (!filter) return CR_INVALID_POINTER;
        if ((flags & 1u) && (filter->empty() || has_two_backslashes(*filter))) return CR_NO_SUCH_VALUE;
        if (flags & 0x200u) {
            GUID cg{};
            if (!parse_guid(*filter, cg)) return CR_INVALID_DATA;
        }
    }
    auto items = id_list_vec(filter ? *filter : std::string(), flags);
    if (wide) {
        auto w = multi_sz_w(items);
        if (w.size() > len) {
            if (!tt_mem_writable(buf, 2)) return CR_INVALID_POINTER;
            WCHAR z = 0; memcpy(buf, &z, 2); return CR_BUFFER_SMALL;
        }
        if (!tt_mem_writable(buf, w.size() * 2)) return CR_INVALID_POINTER;
        memcpy(buf, w.data(), w.size() * 2);
    } else {
        auto a = multi_sz_a(items);
        if (a.size() > len) return CR_BUFFER_SMALL;
        if (!tt_mem_writable(buf, a.size())) return CR_INVALID_POINTER;
        memcpy(buf, a.data(), a.size());
    }
    return CR_SUCCESS;
}
static WINAPI CONFIGRET tt_CM_Get_Device_ID_List_Size_ExW(ULONG *l, const WCHAR *f, ULONG fl, HANDLE m) { std::string fs; if (!safe_probe_opt_wstr(f, fs)) return CR_INVALID_POINTER; return dev_id_list_size(l, f ? &fs : nullptr, fl, m, true); }
static WINAPI CONFIGRET tt_CM_Get_Device_ID_List_Size_ExA(ULONG *l, const char *f, ULONG fl, HANDLE m) { std::string fs; if (!safe_probe_opt_astr(f, fs)) return CR_INVALID_POINTER; return dev_id_list_size(l, f ? &fs : nullptr, fl, m, false); }
static WINAPI CONFIGRET tt_CM_Get_Device_ID_List_SizeW(ULONG *l, const WCHAR *f, ULONG fl) { return tt_CM_Get_Device_ID_List_Size_ExW(l, f, fl, NULL); }
static WINAPI CONFIGRET tt_CM_Get_Device_ID_List_SizeA(ULONG *l, const char *f, ULONG fl) { return tt_CM_Get_Device_ID_List_Size_ExA(l, f, fl, NULL); }
static WINAPI CONFIGRET tt_CM_Get_Device_ID_List_ExW(const WCHAR *f, WCHAR *b, ULONG l, ULONG fl, HANDLE m) { std::string fs; if (!safe_probe_opt_wstr(f, fs)) return CR_INVALID_POINTER; return dev_id_list(f ? &fs : nullptr, b, l, fl, m, true); }
static WINAPI CONFIGRET tt_CM_Get_Device_ID_List_ExA(const char *f, char *b, ULONG l, ULONG fl, HANDLE m) { std::string fs; if (!safe_probe_opt_astr(f, fs)) return CR_INVALID_POINTER; return dev_id_list(f ? &fs : nullptr, b, l, fl, m, false); }
static WINAPI CONFIGRET tt_CM_Get_Device_ID_ListW(const WCHAR *f, WCHAR *b, ULONG l, ULONG fl) { return tt_CM_Get_Device_ID_List_ExW(f, b, l, fl, NULL); }
static WINAPI CONFIGRET tt_CM_Get_Device_ID_ListA(const char *f, char *b, ULONG l, ULONG fl) { return tt_CM_Get_Device_ID_List_ExA(f, b, l, fl, NULL); }

static WINAPI CONFIGRET tt_CM_Get_DevNode_Status_Ex(ULONG *status, ULONG *problem, DWORD dn, ULONG flags, HANDLE m)
{
    CM_LOCAL_ONLY(m);
    if (!status || !problem || !tt_mem_writable(status, sizeof *status) || !tt_mem_writable(problem, sizeof *problem)) return CR_INVALID_POINTER;
    *status = *problem = 0;
    if (flags) return CR_INVALID_FLAG;
    int ni = node_of(dn);
    if (ni < 0) return CR_INVALID_DEVNODE;
    if (!node_copy(ni).present) return CR_NO_SUCH_DEVNODE;
    *status = 0x0180200A;   /* DN_DRIVER_LOADED | DN_STARTED | DN_DISABLEABLE | DN_NT_ENUMERATOR | DN_NT_DRIVER */
    return CR_SUCCESS;
}
static WINAPI CONFIGRET tt_CM_Get_DevNode_Status(ULONG *s, ULONG *p, DWORD dn, ULONG f) { return tt_CM_Get_DevNode_Status_Ex(s, p, dn, f, NULL); }

static CONFIGRET cr_prop(bool found, Prop &p, DEVPROPTYPE *type, BYTE *buf, ULONG *size)
{
    if (!type || !size || !tt_mem_writable(type, sizeof(DEVPROPTYPE)) || !tt_mem_writable(size, sizeof(ULONG))) return CR_INVALID_POINTER;
    ULONG cap = *size;
    if (!buf && cap) return CR_INVALID_POINTER;
    if (!found) { *size = 0; return CR_NO_SUCH_VALUE; }
    *type = p.type;
    *size = (ULONG)p.d.size();
    if (!buf || cap < p.d.size()) return CR_BUFFER_SMALL;
    if (!p.d.empty()) {
        if (!tt_mem_writable(buf, p.d.size())) return CR_INVALID_POINTER;
        memcpy(buf, p.d.data(), p.d.size());
    }
    return CR_SUCCESS;
}
static CONFIGRET cr_prop_keys(const std::vector<DEVPROPKEY> &ks, DEVPROPKEY *out, ULONG *count)
{
    if (!count || !tt_mem_writable(count, sizeof *count)) return CR_INVALID_POINTER;
    ULONG cap = *count;
    if (cap && !out) return CR_INVALID_POINTER;
    *count = (ULONG)ks.size();
    if (cap < ks.size()) return CR_BUFFER_SMALL;
    if (!ks.empty() && out) {
        size_t bytes = ks.size() * sizeof(DEVPROPKEY);
        if (!tt_mem_writable(out, bytes)) return CR_INVALID_POINTER;
        memcpy(out, ks.data(), bytes);
    }
    return CR_SUCCESS;
}
static WINAPI CONFIGRET tt_CM_Get_DevNode_Property_ExW(DWORD dn, const DEVPROPKEY *key, DEVPROPTYPE *type, BYTE *buf, ULONG *size, ULONG flags, HANDLE m)
{
    CM_LOCAL_ONLY(m);
    if (flags) return CR_INVALID_FLAG;
    if (!type || !size || !tt_mem_writable(type, sizeof(DEVPROPTYPE)) || !tt_mem_writable(size, sizeof(ULONG)) || (*size && !buf)) return CR_INVALID_POINTER;
    if (!key) return CR_FAILURE;
    if (!tt_mem_readable(key, sizeof(DEVPROPKEY))) return CR_INVALID_POINTER;
    int ni = node_of(dn);
    if (ni < 0) return CR_INVALID_DEVNODE;
    DEVPROPKEY k = load_propkey(key);
    Prop p;
    return cr_prop(node_prop(ni, k, p), p, type, buf, size);
}
static WINAPI CONFIGRET tt_CM_Get_DevNode_PropertyW(DWORD dn, const DEVPROPKEY *k, DEVPROPTYPE *t, BYTE *b, ULONG *s, ULONG f)
{ return tt_CM_Get_DevNode_Property_ExW(dn, k, t, b, s, f, NULL); }
static WINAPI CONFIGRET tt_CM_Get_DevNode_Property_Keys_Ex(DWORD dn, DEVPROPKEY *keys, ULONG *count, ULONG flags, HANDLE m)
{
    CM_LOCAL_ONLY(m);
    if (flags) return CR_INVALID_FLAG;
    if (!count || !tt_mem_writable(count, sizeof *count)) return CR_INVALID_POINTER;
    if (*count && !keys) return CR_INVALID_POINTER;
    int ni = node_of(dn);
    if (ni < 0) return CR_INVALID_DEVNODE;
    return cr_prop_keys(collect_node_prop_keys(ni), keys, count);
}
static WINAPI CONFIGRET tt_CM_Get_DevNode_Property_Keys(DWORD dn, DEVPROPKEY *k, ULONG *c, ULONG f)
{ return tt_CM_Get_DevNode_Property_Keys_Ex(dn, k, c, f, NULL); }

static CONFIGRET devnode_registry_get(DWORD dn, ULONG prop, ULONG *type, void *buf, ULONG *len, ULONG flags, HANDLE m, bool wide)
{
    CM_LOCAL_ONLY(m);
    if (!len || !tt_mem_writable(len, sizeof(ULONG)) || (type && !tt_mem_writable(type, sizeof(ULONG)))) return CR_INVALID_POINTER;
    if (flags) return CR_INVALID_FLAG;
    int ni = node_of(dn);
    if (ni < 0) return CR_INVALID_DEVNODE;
    if (!prop || prop > 0x25) return CR_INVALID_PROPERTY;   /* CM_DRP_x = SPDRP_x + 1 */
    DWORD cap = *len, req = 0, rt = 0;
    DWORD err = dev_reg_prop_get(ni, prop - 1, &rt, (BYTE *)buf, cap, &req, wide);
    if (err == 0 || err == ERROR_INSUFFICIENT_BUFFER) {
        if (type) *type = rt;
        *len = req;
    } else if (err == ERROR_INVALID_DATA || err == ERROR_INVALID_CLASS || err == ERROR_KEY_DOES_NOT_EXIST || err == ERROR_NO_SUCH_DEVINST) {
        *len = 0;
    }
    return map_win32_to_cr(err);
}
static CONFIGRET devnode_registry_set(DWORD dn, ULONG prop, const void *buf, ULONG len, ULONG flags, HANDLE m, bool wide)
{
    CM_LOCAL_ONLY(m);
    if (flags) return CR_INVALID_FLAG;
    int ni = node_of(dn);
    if (ni < 0) return CR_INVALID_DEVNODE;
    if (!prop || prop > 0x25) return CR_INVALID_PROPERTY;
    return map_win32_to_cr(dev_reg_prop_set(ni, prop - 1, (const BYTE *)buf, len, wide));
}
static WINAPI CONFIGRET tt_CM_Get_DevNode_Registry_Property_ExW(DWORD dn, ULONG p, ULONG *t, void *b, ULONG *l, ULONG f, HANDLE m) { return devnode_registry_get(dn, p, t, b, l, f, m, true); }
static WINAPI CONFIGRET tt_CM_Get_DevNode_Registry_Property_ExA(DWORD dn, ULONG p, ULONG *t, void *b, ULONG *l, ULONG f, HANDLE m) { return devnode_registry_get(dn, p, t, b, l, f, m, false); }
static WINAPI CONFIGRET tt_CM_Get_DevNode_Registry_PropertyW(DWORD dn, ULONG p, ULONG *t, void *b, ULONG *l, ULONG f) { return devnode_registry_get(dn, p, t, b, l, f, NULL, true); }
static WINAPI CONFIGRET tt_CM_Get_DevNode_Registry_PropertyA(DWORD dn, ULONG p, ULONG *t, void *b, ULONG *l, ULONG f) { return devnode_registry_get(dn, p, t, b, l, f, NULL, false); }
static WINAPI CONFIGRET tt_CM_Set_DevNode_Registry_Property_ExW(DWORD dn, ULONG p, const void *b, ULONG l, ULONG f, HANDLE m) { return devnode_registry_set(dn, p, b, l, f, m, true); }
static WINAPI CONFIGRET tt_CM_Set_DevNode_Registry_Property_ExA(DWORD dn, ULONG p, const void *b, ULONG l, ULONG f, HANDLE m) { return devnode_registry_set(dn, p, b, l, f, m, false); }
static WINAPI CONFIGRET tt_CM_Set_DevNode_Registry_PropertyW(DWORD dn, ULONG p, const void *b, ULONG l, ULONG f) { return devnode_registry_set(dn, p, b, l, f, NULL, true); }
static WINAPI CONFIGRET tt_CM_Set_DevNode_Registry_PropertyA(DWORD dn, ULONG p, const void *b, ULONG l, ULONG f) { return devnode_registry_set(dn, p, b, l, f, NULL, false); }

static CONFIGRET devnode_custom_prop(DWORD dn, const std::string &name, ULONG *type, void *buf, ULONG *len, ULONG flags, HANDLE m, bool wide)
{
    CM_LOCAL_ONLY(m);
    if (!len || !tt_mem_writable(len, sizeof *len) || (type && !tt_mem_writable(type, sizeof *type))) return CR_INVALID_POINTER;
    if (flags & ~1u /* CM_CUSTOMDEVPROP_MERGE_MULTISZ */) return CR_INVALID_FLAG;
    DWORD cap = *len;
    if (cap && !buf) return CR_INVALID_POINTER;
    int ni = node_of(dn);
    if (ni < 0) return CR_INVALID_DEVNODE;
    DWORD req = 0, rt = 0;
    DWORD err = dev_custom_prop_get(ni, name, flags, &rt, (BYTE *)buf, cap, &req, wide);
    if (err == 0 || err == ERROR_INSUFFICIENT_BUFFER) {
        if (type) *type = rt;
        *len = req;
    }
    return map_win32_to_cr(err);
}
static WINAPI CONFIGRET tt_CM_Get_DevNode_Custom_Property_ExW(DWORD dn, const WCHAR *n, ULONG *t, void *b, ULONG *l, ULONG f, HANDLE m)
{ CM_LOCAL_ONLY(m); if (!n) return CR_INVALID_POINTER; std::string ns; if (!safe_probe_wstr(n, ns)) return CR_INVALID_POINTER; return devnode_custom_prop(dn, ns, t, b, l, f, m, true); }
static WINAPI CONFIGRET tt_CM_Get_DevNode_Custom_Property_ExA(DWORD dn, const char *n, ULONG *t, void *b, ULONG *l, ULONG f, HANDLE m)
{ CM_LOCAL_ONLY(m); if (!n) return CR_INVALID_POINTER; std::string ns; if (!safe_probe_astr(n, ns)) return CR_INVALID_POINTER; return devnode_custom_prop(dn, ns, t, b, l, f, m, false); }
static WINAPI CONFIGRET tt_CM_Get_DevNode_Custom_PropertyW(DWORD dn, const WCHAR *n, ULONG *t, void *b, ULONG *l, ULONG f)
{ return tt_CM_Get_DevNode_Custom_Property_ExW(dn, n, t, b, l, f, NULL); }
static WINAPI CONFIGRET tt_CM_Get_DevNode_Custom_PropertyA(DWORD dn, const char *n, ULONG *t, void *b, ULONG *l, ULONG f)
{ return tt_CM_Get_DevNode_Custom_Property_ExA(dn, n, t, b, l, f, NULL); }

/* the interface list: paths of interfaces of class g, of one device or all, present or all */
static std::vector<std::string> iface_list_vec(const GUID &gg, const std::string &dev, ULONG flags, bool do_sync)
{
    want_iface_class(&gg);
    if (do_sync) sync_nodes();
    std::vector<std::string> out;
    tt::SysvScopedLock l(nodes_lock);
    for (size_t i = 0; i < nodes.size(); i++) {
        const auto &n = nodes[i];
        if (!n.registered) continue;
        const GUID *ic = iface_class(n);
        if (ic && tt_guid_eq(*ic, gg)) {
            if (((flags & 1 /* ALL_DEVICES */) || n.present) && (dev.empty() || !strcasecmp(n.id.c_str(), dev.c_str()))) {
                if (!tt::try_vec_grow(out, out.size() + 1u)) break;
                out.push_back(iface_path_for(n, *ic));
            }
        }
    }
    for (const auto &c : custom_ifaces) {
        if (c.removed || c.ni < 0 || (size_t)c.ni >= nodes.size() || !tt_guid_eq(c.cls, gg)) continue;
        const auto &n = nodes[c.ni];
        if (!n.registered || n.removed) continue;
        if (!(flags & 1) && (!c.active || !n.present)) continue;
        if (!dev.empty() && strcasecmp(n.id.c_str(), dev.c_str())) continue;
        if (!tt::try_vec_grow(out, out.size() + 1u)) break;
        out.push_back(iface_path_for(n, c.cls, c.ref));
    }
    return out;
}
static bool valid_dev_instance_id(const std::string &dev)
{
    size_t s1 = dev.find('\\');
    if (s1 == std::string::npos || s1 == 0) return false;
    size_t s2 = dev.find('\\', s1 + 1);
    return s2 != std::string::npos && s2 > s1 + 1 && s2 + 1 < dev.size();
}
static CONFIGRET iface_list_size(ULONG *len, const GUID *g, const std::string &dev, ULONG flags, HANDLE m, bool wide)
{
    CM_LOCAL_ONLY(m);
    if (!len || !tt_mem_writable(len, sizeof *len)) return CR_INVALID_POINTER;
    *len = 0;
    if (!g) return CR_FAILURE;
    if (!tt_mem_readable(g, sizeof(GUID))) return CR_INVALID_POINTER;
    if (flags & ~1u) return CR_INVALID_FLAG;
    GUID gg = load_guid(g);
    want_iface_class(&gg);
    bool synced = false;
    if (!dev.empty()) {
        if (!valid_dev_instance_id(dev)) return CR_INVALID_DEVNODE;
        int ni = find_id(dev.c_str());
        if (ni < 0) { sync_nodes(); synced = true; ni = find_id(dev.c_str()); }
        if (ni < 0 || !node_copy(ni).registered) return CR_NO_SUCH_DEVNODE;
    }
    auto items = iface_list_vec(gg, dev, flags, !synced);
    *len = wide ? (ULONG)multi_sz_w(items).size() : (ULONG)multi_sz_a(items).size();
    return CR_SUCCESS;
}
static CONFIGRET get_iface_list(const GUID *g, const std::string &dev, void *buf, ULONG len, ULONG flags, HANDLE m, bool wide)
{
    CM_LOCAL_ONLY(m);
    if (!buf) return CR_INVALID_POINTER;
    if (!g) return CR_FAILURE;
    if (!tt_mem_readable(g, sizeof(GUID))) return CR_INVALID_POINTER;
    if (flags & ~1u) return CR_INVALID_FLAG;
    if (!len) return CR_INVALID_POINTER;
    GUID gg = load_guid(g);
    want_iface_class(&gg);
    bool synced = false;
    if (!dev.empty()) {
        if (!valid_dev_instance_id(dev)) return CR_INVALID_DEVNODE;
        int ni = find_id(dev.c_str());
        if (ni < 0) { sync_nodes(); synced = true; ni = find_id(dev.c_str()); }
        if (ni < 0 || !node_copy(ni).registered) return CR_NO_SUCH_DEVNODE;
    }
    auto items = iface_list_vec(gg, dev, flags, !synced);
    if (wide) {
        auto w = multi_sz_w(items);
        if (w.size() > len) {
            if (!tt_mem_writable(buf, 2)) return CR_INVALID_POINTER;
            WCHAR z = 0; memcpy(buf, &z, 2); return CR_BUFFER_SMALL;
        }
        if (!tt_mem_writable(buf, w.size() * 2)) return CR_INVALID_POINTER;
        memcpy(buf, w.data(), w.size() * 2);
    } else {
        auto a = multi_sz_a(items);
        if (a.size() > len) {
            if (!tt_mem_writable(buf, 1)) return CR_INVALID_POINTER;
            *(char *)buf = 0; return CR_BUFFER_SMALL;
        }
        if (!tt_mem_writable(buf, a.size())) return CR_INVALID_POINTER;
        memcpy(buf, a.data(), a.size());
    }
    return CR_SUCCESS;
}
static WINAPI CONFIGRET tt_CM_Get_Device_Interface_List_Size_ExW(ULONG *l, const GUID *g, const WCHAR *d, ULONG f, HANDLE m) { std::string ds; if (!safe_probe_opt_wstr(d, ds)) return CR_INVALID_POINTER; return iface_list_size(l, g, ds, f, m, true); }
static WINAPI CONFIGRET tt_CM_Get_Device_Interface_List_Size_ExA(ULONG *l, const GUID *g, const char *d, ULONG f, HANDLE m) { std::string ds; if (!safe_probe_opt_astr(d, ds)) return CR_INVALID_POINTER; return iface_list_size(l, g, ds, f, m, false); }
static WINAPI CONFIGRET tt_CM_Get_Device_Interface_List_SizeW(ULONG *l, const GUID *g, const WCHAR *d, ULONG f) { return tt_CM_Get_Device_Interface_List_Size_ExW(l, g, d, f, NULL); }
static WINAPI CONFIGRET tt_CM_Get_Device_Interface_List_SizeA(ULONG *l, const GUID *g, const char *d, ULONG f) { return tt_CM_Get_Device_Interface_List_Size_ExA(l, g, d, f, NULL); }
static WINAPI CONFIGRET tt_CM_Get_Device_Interface_List_ExW(const GUID *g, const WCHAR *d, WCHAR *b, ULONG n, ULONG f, HANDLE m) { std::string ds; if (!safe_probe_opt_wstr(d, ds)) return CR_INVALID_POINTER; return get_iface_list(g, ds, b, n, f, m, true); }
static WINAPI CONFIGRET tt_CM_Get_Device_Interface_List_ExA(const GUID *g, const char *d, char *b, ULONG n, ULONG f, HANDLE m) { std::string ds; if (!safe_probe_opt_astr(d, ds)) return CR_INVALID_POINTER; return get_iface_list(g, ds, b, n, f, m, false); }
static WINAPI CONFIGRET tt_CM_Get_Device_Interface_ListW(const GUID *g, const WCHAR *d, WCHAR *b, ULONG n, ULONG f) { return tt_CM_Get_Device_Interface_List_ExW(g, d, b, n, f, NULL); }
static WINAPI CONFIGRET tt_CM_Get_Device_Interface_ListA(const GUID *g, const char *d, char *b, ULONG n, ULONG f) { return tt_CM_Get_Device_Interface_List_ExA(g, d, b, n, f, NULL); }

static bool valid_iface_path_syntax(const std::string &p)
{
    if (p.size() < 46) return false;
    size_t ob = p.rfind('{');
    if (ob == std::string::npos || ob < 5 || p[ob - 1] != '#') return false;
    if (ob + 38 > p.size() || p[ob + 37] != '}') return false;
    GUID g{};
    return parse_guid(p.substr(ob, 38), g);
}
static WINAPI CONFIGRET tt_CM_Get_Device_Interface_Property_ExW(const WCHAR *path, const DEVPROPKEY *key, DEVPROPTYPE *type, BYTE *buf, ULONG *size, ULONG flags, HANDLE m)
{
    CM_LOCAL_ONLY(m);
    if (!path || !size || !type || !tt_mem_writable(size, sizeof *size) || !tt_mem_writable(type, sizeof *type) || (*size && !buf)) return CR_INVALID_POINTER;
    if (!key) return CR_FAILURE;
    if (!tt_mem_readable(key, sizeof(DEVPROPKEY))) return CR_INVALID_POINTER;
    if (flags) return CR_INVALID_FLAG;
    std::string p8;
    if (!safe_probe_wstr(path, p8)) return CR_INVALID_POINTER;
    IfaceRef ir;
    if (!find_iface_ex(p8.c_str(), false, ir) && !find_iface_ex(p8.c_str(), true, ir)) {
        *size = 0;
        return CR_NO_SUCH_DEVICE_INTERFACE;
    }
    DEVPROPKEY k = load_propkey(key);
    Prop p;
    return cr_prop(iface_prop_ref(ir, k, p), p, type, buf, size);
}
static WINAPI CONFIGRET tt_CM_Get_Device_Interface_PropertyW(const WCHAR *p, const DEVPROPKEY *k, DEVPROPTYPE *t, BYTE *b, ULONG *s, ULONG f)
{ return tt_CM_Get_Device_Interface_Property_ExW(p, k, t, b, s, f, NULL); }
static WINAPI CONFIGRET tt_CM_Get_Device_Interface_Property_Keys_ExW(const WCHAR *path, DEVPROPKEY *keys, ULONG *count, ULONG flags, HANDLE m)
{
    CM_LOCAL_ONLY(m);
    if (!path || !count || !tt_mem_writable(count, sizeof *count)) return CR_INVALID_POINTER;
    if (*count && !keys) return CR_INVALID_POINTER;
    if (flags) return CR_INVALID_FLAG;
    std::string p8;
    if (!safe_probe_wstr(path, p8)) return CR_INVALID_POINTER;
    if (!valid_iface_path_syntax(p8)) { *count = 0; return CR_INVALID_DATA; }
    IfaceRef ir;
    if (!find_iface_ex(p8.c_str(), false, ir) && !find_iface_ex(p8.c_str(), true, ir)) { *count = 0; return CR_NO_SUCH_DEVICE_INTERFACE; }
    return cr_prop_keys(collect_iface_prop_keys(ir), keys, count);
}
static WINAPI CONFIGRET tt_CM_Get_Device_Interface_Property_KeysW(const WCHAR *p, DEVPROPKEY *k, ULONG *c, ULONG f)
{ return tt_CM_Get_Device_Interface_Property_Keys_ExW(p, k, c, f, NULL); }

static CONFIGRET iface_alias(const std::string &path, const GUID *alias_guid, void *out, ULONG *len, ULONG flags, bool wide)
{
    if (!alias_guid || !len || !tt_mem_readable(alias_guid, sizeof(GUID)) || !tt_mem_writable(len, sizeof *len)) return CR_INVALID_POINTER;
    if (flags) return CR_INVALID_FLAG;
    ULONG cap = *len;
    if (cap && !out) return CR_INVALID_POINTER;
    GUID ag = load_guid(alias_guid);
    IfaceRef src, dst;
    if (!find_iface_ex(path.c_str(), false, src) && !find_iface_ex(path.c_str(), true, src)) return CR_NO_SUCH_DEVICE_INTERFACE;
    if (!find_iface_alias(src, ag, dst)) return CR_NO_SUCH_DEVICE_INTERFACE;
    std::string ap = iface_path_for(node_copy(dst.ni), dst.cls, dst.ref);
    ULONG need = wide ? put_w(ap, NULL, 0) : put_a(ap, NULL, 0);
    *len = need;
    if (!out || cap < need) return CR_BUFFER_SMALL;
    if (!tt_mem_writable(out, (size_t)need * (wide ? sizeof(WCHAR) : 1u))) return CR_INVALID_POINTER;
    if (wide) put_w(ap, (WCHAR *)out, cap); else put_a(ap, (char *)out, cap);
    return CR_SUCCESS;
}
static WINAPI CONFIGRET tt_CM_Get_Device_Interface_AliasW(const WCHAR *p, const GUID *g, WCHAR *o, ULONG *l, ULONG f)
{ if (!p) return CR_INVALID_POINTER; std::string ps; if (!safe_probe_wstr(p, ps)) return CR_INVALID_POINTER; return iface_alias(ps, g, o, l, f, true); }
static WINAPI CONFIGRET tt_CM_Get_Device_Interface_AliasA(const char *p, const GUID *g, char *o, ULONG *l, ULONG f)
{ if (!p) return CR_INVALID_POINTER; std::string ps; if (!safe_probe_astr(p, ps)) return CR_INVALID_POINTER; return iface_alias(ps, g, o, l, f, false); }

static WINAPI DWORD tt_CM_MapCrToWin32Err(CONFIGRET cr, DWORD def)
{
    switch (cr) {
    case CR_SUCCESS: return 0;
    case CR_OUT_OF_MEMORY: return ERROR_NOT_ENOUGH_MEMORY;
    case CR_INVALID_POINTER: return ERROR_INVALID_USER_BUFFER;
    case CR_INVALID_FLAG: return ERROR_INVALID_FLAGS;
    case CR_INVALID_DEVNODE: case CR_INVALID_DEVICE_ID: case CR_INVALID_MACHINENAME: case CR_INVALID_PROPERTY: case CR_INVALID_REFERENCE_STRING: return ERROR_INVALID_DATA;
    case CR_NO_SUCH_DEVNODE: case CR_NO_SUCH_VALUE: case CR_NO_SUCH_DEVICE_INTERFACE: return ERROR_NOT_FOUND_;
    case CR_ALREADY_SUCH_DEVNODE: return ERROR_ALREADY_EXISTS;
    case CR_BUFFER_SMALL: return ERROR_INSUFFICIENT_BUFFER;
    case CR_NO_REGISTRY_HANDLE: return ERROR_INVALID_HANDLE;
    case CR_REGISTRY_ERROR: return 1015;   /* ERROR_REGISTRY_CORRUPT */
    case CR_NO_SUCH_REGISTRY_KEY: return ERROR_FILE_NOT_FOUND;
    case CR_REMOTE_COMM_FAILURE: case CR_MACHINE_UNAVAILABLE: case CR_NO_CM_SERVICES: return 1062;   /* ERROR_SERVICE_NOT_ACTIVE */
    case CR_ACCESS_DENIED: return ERROR_ACCESS_DENIED;
    case CR_CALL_NOT_IMPLEMENTED: return 120;   /* ERROR_CALL_NOT_IMPLEMENTED */
    }
    return def;
}
static WINAPI CONFIGRET tt_CM_Enumerate_Classes_Ex(ULONG index, GUID *out, ULONG flags, HANDLE m)
{
    CM_LOCAL_ONLY(m);
    if (!out || !tt_mem_writable(out, sizeof(GUID))) return CR_INVALID_POINTER;
    if (flags & ~1u /* CM_ENUMERATE_CLASSES_BITS */) return CR_INVALID_FLAG;
    if (flags == 0 /* CM_ENUMERATE_CLASSES_INSTALLER */) {
        if (index >= sizeof classes / sizeof classes[0]) return CR_NO_SUCH_VALUE;
        store_guid(out, classes[index].guid);
        return CR_SUCCESS;
    }
    std::vector<GUID> ifc;
    for (auto *g : builtin_iface_classes) ifc.push_back(*g);
    {
        tt::SysvScopedLock l(nodes_lock);
        for (const auto &ci : custom_ifaces) {
            if (ci.ni < 0 || (size_t)ci.ni >= nodes.size() || !nodes[ci.ni].registered) continue;
            bool seen = false;
            for (const auto &g : ifc) if (tt_guid_eq(g, ci.cls)) { seen = true; break; }
            if (!seen) {
                if (!tt::try_vec_grow(ifc, ifc.size() + 1u)) break;
                ifc.push_back(ci.cls);
            }
        }
    }
    if (index >= ifc.size()) return CR_NO_SUCH_VALUE;
    store_guid(out, ifc[index]);
    return CR_SUCCESS;
}
static WINAPI CONFIGRET tt_CM_Enumerate_Classes(ULONG i, GUID *o, ULONG f) { return tt_CM_Enumerate_Classes_Ex(i, o, f, NULL); }

static CONFIGRET enum_enumerators(ULONG index, void *buf, ULONG *len, ULONG flags, HANDLE m, bool wide)
{
    CM_LOCAL_ONLY(m);
    if (!buf || !len || !tt_mem_writable(len, sizeof *len)) return CR_INVALID_POINTER;
    if (flags) return CR_INVALID_FLAG;
    ULONG cap = *len;
    if (!cap) return CR_INVALID_DATA;
    sync_nodes();
    std::vector<std::string> enums;
    {
        tt::SysvScopedLock l(nodes_lock);
        for (size_t i = 1; i < nodes.size(); i++) {
            if (!nodes[i].registered) continue;
            size_t bs = nodes[i].id.find('\\');
            std::string e = bs == std::string::npos ? nodes[i].id : nodes[i].id.substr(0, bs);
            if (e.empty()) continue;
            bool seen = false;
            for (const auto &x : enums) if (!strcasecmp(x.c_str(), e.c_str())) { seen = true; break; }
            if (!seen) {
                if (!tt::try_vec_grow(enums, enums.size() + 1u)) break;
                enums.push_back(std::move(e));
            }
        }
    }
    if (index >= enums.size()) return CR_NO_SUCH_VALUE;
    ULONG need = wide ? put_w(enums[index], NULL, 0) : put_a(enums[index], NULL, 0);
    *len = need;
    if (cap < need) return CR_BUFFER_SMALL;
    if (!tt_mem_writable(buf, (size_t)need * (wide ? sizeof(WCHAR) : 1u))) return CR_INVALID_POINTER;
    if (wide) put_w(enums[index], (WCHAR *)buf, cap); else put_a(enums[index], (char *)buf, cap);
    return CR_SUCCESS;
}
static WINAPI CONFIGRET tt_CM_Enumerate_Enumerators_ExW(ULONG i, WCHAR *b, ULONG *l, ULONG f, HANDLE m) { return enum_enumerators(i, b, l, f, m, true); }
static WINAPI CONFIGRET tt_CM_Enumerate_Enumerators_ExA(ULONG i, char *b, ULONG *l, ULONG f, HANDLE m) { return enum_enumerators(i, b, l, f, m, false); }
static WINAPI CONFIGRET tt_CM_Enumerate_EnumeratorsW(ULONG i, WCHAR *b, ULONG *l, ULONG f) { return enum_enumerators(i, b, l, f, NULL, true); }
static WINAPI CONFIGRET tt_CM_Enumerate_EnumeratorsA(ULONG i, char *b, ULONG *l, ULONG f) { return enum_enumerators(i, b, l, f, NULL, false); }

static CONFIGRET class_key_name(const GUID *cls, void *out, ULONG *len, ULONG flags, HANDLE m, bool wide)
{
    CM_LOCAL_ONLY(m);
    if (!cls || !len || !tt_mem_readable(cls, sizeof(GUID)) || !tt_mem_writable(len, sizeof *len)) return CR_INVALID_POINTER;
    if (flags) return CR_INVALID_FLAG;
    ULONG cap = *len;
    if (cap && !out) return CR_INVALID_POINTER;
    GUID c = load_guid(cls);
    std::string gs = guid_str(c, false);
    *len = 39;
    if (cap < 39) return CR_BUFFER_SMALL;
    if (!tt_mem_writable(out, 39u * (wide ? sizeof(WCHAR) : 1u))) return CR_INVALID_POINTER;
    if (wide) put_w(gs, (WCHAR *)out, cap); else put_a(gs, (char *)out, cap);
    return CR_SUCCESS;
}
static WINAPI CONFIGRET tt_CM_Get_Class_Key_Name_ExW(const GUID *c, WCHAR *n, ULONG *l, ULONG f, HANDLE m) { return class_key_name(c, n, l, f, m, true); }
static WINAPI CONFIGRET tt_CM_Get_Class_Key_Name_ExA(const GUID *c, char *n, ULONG *l, ULONG f, HANDLE m) { return class_key_name(c, n, l, f, m, false); }
static WINAPI CONFIGRET tt_CM_Get_Class_Key_NameW(const GUID *c, WCHAR *n, ULONG *l, ULONG f) { return class_key_name(c, n, l, f, NULL, true); }
static WINAPI CONFIGRET tt_CM_Get_Class_Key_NameA(const GUID *c, char *n, ULONG *l, ULONG f) { return class_key_name(c, n, l, f, NULL, false); }

static CONFIGRET cm_class_name(const GUID *cls, void *out, ULONG *len, ULONG flags, HANDLE m, bool wide)
{
    CM_LOCAL_ONLY(m);
    if (!cls || !len || !tt_mem_readable(cls, sizeof(GUID)) || !tt_mem_writable(len, sizeof *len)) return CR_INVALID_POINTER;
    if (flags) return CR_INVALID_FLAG;
    ULONG cap = *len;
    if (cap && !out) return CR_INVALID_POINTER;
    GUID c = load_guid(cls);
    std::string name;
    bool key_exists = false;
    if (!lookup_class_name(c, false, name, &key_exists))
        return key_exists ? CR_NO_SUCH_VALUE : CR_NO_SUCH_REGISTRY_KEY;
    ULONG need = wide ? put_w(name, NULL, 0) : put_a(name, NULL, 0);
    *len = need;
    if (!out || cap < need) return CR_BUFFER_SMALL;
    if (!tt_mem_writable(out, (size_t)need * (wide ? sizeof(WCHAR) : 1u))) return CR_INVALID_POINTER;
    if (wide) put_w(name, (WCHAR *)out, cap);
    else put_a(name, (char *)out, cap);
    return CR_SUCCESS;
}
static WINAPI CONFIGRET tt_CM_Get_Class_Name_ExW(const GUID *c, WCHAR *n, ULONG *l, ULONG f, HANDLE m) { return cm_class_name(c, n, l, f, m, true); }
static WINAPI CONFIGRET tt_CM_Get_Class_Name_ExA(const GUID *c, char *n, ULONG *l, ULONG f, HANDLE m) { return cm_class_name(c, n, l, f, m, false); }
static WINAPI CONFIGRET tt_CM_Get_Class_NameW(const GUID *c, WCHAR *n, ULONG *l, ULONG f) { return cm_class_name(c, n, l, f, NULL, true); }
static WINAPI CONFIGRET tt_CM_Get_Class_NameA(const GUID *c, char *n, ULONG *l, ULONG f) { return cm_class_name(c, n, l, f, NULL, false); }

static WINAPI CONFIGRET tt_CM_Get_Class_Property_ExW(const GUID *cls, const DEVPROPKEY *key, DEVPROPTYPE *type, BYTE *buf, ULONG *size, ULONG flags, HANDLE m)
{
    CM_LOCAL_ONLY(m);
    if (!cls || !type || !size || !tt_mem_readable(cls, sizeof(GUID)) || !tt_mem_writable(type, sizeof *type) || !tt_mem_writable(size, sizeof *size) || (*size && !buf)) return CR_INVALID_POINTER;
    if (!key) return CR_FAILURE;
    if (!tt_mem_readable(key, sizeof(DEVPROPKEY))) return CR_INVALID_POINTER;
    if (flags & ~1u) return CR_INVALID_FLAG;
    GUID c = load_guid(cls);
    DEVPROPKEY k = load_propkey(key);
    bool iface = (flags == 1);
    if (!class_exists(c, iface)) { *size = 0; return CR_NO_SUCH_REGISTRY_KEY; }
    Prop p;
    return cr_prop(class_prop(c, iface, k, p), p, type, buf, size);
}
static WINAPI CONFIGRET tt_CM_Get_Class_PropertyW(const GUID *c, const DEVPROPKEY *k, DEVPROPTYPE *t, BYTE *b, ULONG *s, ULONG f)
{ return tt_CM_Get_Class_Property_ExW(c, k, t, b, s, f, NULL); }
static WINAPI CONFIGRET tt_CM_Get_Class_Property_Keys_Ex(const GUID *cls, DEVPROPKEY *keys, ULONG *count, ULONG flags, HANDLE m)
{
    CM_LOCAL_ONLY(m);
    if (!cls || !count || !tt_mem_readable(cls, sizeof(GUID)) || !tt_mem_writable(count, sizeof *count)) return CR_INVALID_POINTER;
    if (*count && !keys) return CR_INVALID_POINTER;
    if (flags & ~1u) return CR_INVALID_FLAG;
    GUID c = load_guid(cls);
    bool iface = (flags == 1);
    if (!class_exists(c, iface)) { *count = 0; return CR_NO_SUCH_REGISTRY_KEY; }
    return cr_prop_keys(collect_class_prop_keys(c, iface), keys, count);
}
static WINAPI CONFIGRET tt_CM_Get_Class_Property_Keys(const GUID *c, DEVPROPKEY *k, ULONG *cnt, ULONG f)
{ return tt_CM_Get_Class_Property_Keys_Ex(c, k, cnt, f, NULL); }

static CONFIGRET cm_class_reg_get(const GUID *cls, ULONG prop, ULONG *type, void *buf, ULONG *len, ULONG flags, HANDLE m, bool wide)
{
    CM_LOCAL_ONLY(m);
    if (!cls || !len || !tt_mem_readable(cls, sizeof(GUID)) || !tt_mem_writable(len, sizeof(ULONG)) || (type && !tt_mem_writable(type, sizeof(ULONG)))) return CR_INVALID_POINTER;
    if (flags) return CR_INVALID_FLAG;
    if (!prop) return CR_INVALID_PROPERTY;
    GUID c = load_guid(cls);
    DWORD cap = *len, req = 0, rt = 0;
    DWORD err = class_reg_prop_get(c, prop - 1, &rt, (BYTE *)buf, cap, &req, wide);
    if (err == 0 || err == ERROR_INSUFFICIENT_BUFFER) {
        if (type) *type = rt;
        *len = req;
    } else if (err == ERROR_INVALID_DATA || err == ERROR_INVALID_CLASS || err == ERROR_KEY_DOES_NOT_EXIST || err == ERROR_NO_SUCH_DEVINST) {
        *len = 0;
    }
    return map_win32_to_cr(err);
}
static CONFIGRET cm_class_reg_set(const GUID *cls, ULONG prop, const void *buf, ULONG len, ULONG flags, HANDLE m, bool wide)
{
    CM_LOCAL_ONLY(m);
    if (!cls || !tt_mem_readable(cls, sizeof(GUID))) return CR_INVALID_POINTER;
    if (flags) return CR_INVALID_FLAG;
    if (!prop) return CR_INVALID_PROPERTY;
    GUID c = load_guid(cls);
    return map_win32_to_cr(class_reg_prop_set(c, prop - 1, (const BYTE *)buf, len, wide));
}
static WINAPI CONFIGRET tt_CM_Get_Class_Registry_PropertyW(const GUID *c, ULONG p, ULONG *t, void *b, ULONG *l, ULONG f, HANDLE m) { return cm_class_reg_get(c, p, t, b, l, f, m, true); }
static WINAPI CONFIGRET tt_CM_Get_Class_Registry_PropertyA(const GUID *c, ULONG p, ULONG *t, void *b, ULONG *l, ULONG f, HANDLE m) { return cm_class_reg_get(c, p, t, b, l, f, m, false); }
static WINAPI CONFIGRET tt_CM_Set_Class_Registry_PropertyW(const GUID *c, ULONG p, const void *b, ULONG l, ULONG f, HANDLE m) { return cm_class_reg_set(c, p, b, l, f, m, true); }
static WINAPI CONFIGRET tt_CM_Set_Class_Registry_PropertyA(const GUID *c, ULONG p, const void *b, ULONG l, ULONG f, HANDLE m) { return cm_class_reg_set(c, p, b, l, f, m, false); }

static WINAPI CONFIGRET tt_CM_Open_Class_Key_ExW(const GUID *cls, const WCHAR *name, DWORD access, DWORD disp, HANDLE *key, ULONG flags, HANDLE machine)
{
    if (!key || !tt_mem_writable(key, sizeof *key)) return CR_INVALID_POINTER;
    *key = NULL;
    CM_LOCAL_ONLY(machine);
    if (cls && !tt_mem_readable(cls, sizeof(GUID))) return CR_INVALID_POINTER;
    if (flags & ~1u) return CR_INVALID_FLAG;
    if (disp > 1) return CR_INVALID_DATA;
    std::string ns;
    if (!safe_probe_opt_wstr(name, ns)) return CR_INVALID_POINTER;
    if (!ns.empty()) {
        /* pszClassName is never concatenated as a registry subkey; reject path injection or root-key class name */
        if (!cls || !valid_class_name(ns)) return CR_INVALID_DATA;
    }
    bool iface = (flags == 1);
    GUID c{};
    std::string path = iface ? "SYSTEM\\ControlSet001\\Control\\DeviceClasses" : "SYSTEM\\ControlSet001\\Control\\Class";
    if (cls) { c = load_guid(cls); path += "\\" + guid_str(c); }
    bool builtin = !cls || is_builtin_class(c, iface);
    LONG r = reg_open_or_create(HKEY_LOCAL_MACHINE_, path, access, disp == 1 || builtin, key);
    if (r == 2 && builtin) {
        seed_builtin_class_key(cls ? &c : nullptr, iface, path);
        r = reg_open_or_create(HKEY_LOCAL_MACHINE_, path, access, true, key);
    }
    return r == 0 ? CR_SUCCESS : r == 2 ? CR_NO_SUCH_REGISTRY_KEY : r == 5 ? CR_ACCESS_DENIED : CR_REGISTRY_ERROR;
}
static WINAPI CONFIGRET tt_CM_Open_Class_Key_ExA(const GUID *cls, const char *name, DWORD access, DWORD disp, HANDLE *key, ULONG flags, HANDLE machine)
{
    WCHAR *w = NULL;
    if (name) {
        std::string ns;
        bool oom = false;
        if (!tt_peek_guest_astr(name, ns, false, &oom)) return oom ? CR_OUT_OF_MEMORY : CR_INVALID_POINTER;
        if (ns.size() > (size_t)INT_MAX) return CR_OUT_OF_MEMORY;
        w = tt_acp2w(ns.data(), (int)ns.size());
        if (!w) return CR_OUT_OF_MEMORY;
    }
    CONFIGRET r = tt_CM_Open_Class_Key_ExW(cls, w, access, disp, key, flags, machine);
    free(w);
    return r;
}
static WINAPI CONFIGRET tt_CM_Open_Class_KeyW(const GUID *c, const WCHAR *n, DWORD a, DWORD d, HANDLE *k, ULONG f) { return tt_CM_Open_Class_Key_ExW(c, n, a, d, k, f, NULL); }
static WINAPI CONFIGRET tt_CM_Open_Class_KeyA(const GUID *c, const char *n, DWORD a, DWORD d, HANDLE *k, ULONG f) { return tt_CM_Open_Class_Key_ExA(c, n, a, d, k, f, NULL); }

static WINAPI CONFIGRET tt_CM_Open_DevNode_Key_Ex(DWORD dn, DWORD access, ULONG profile, DWORD disp, HANDLE *key, ULONG flags, HANDLE machine)
{
    if (!key || !tt_mem_writable(key, sizeof *key)) return CR_INVALID_POINTER;
    *key = NULL;
    CM_LOCAL_ONLY(machine);
    if (flags & ~0x301u) return CR_INVALID_FLAG;
    if ((flags & 0x300u) == 0x300u) return CR_INVALID_FLAG;
    if (disp > 1) return CR_INVALID_DATA;
    int ni = node_of(dn);
    if (ni < 0) return CR_INVALID_DEVNODE;
    bool is_cfg = (flags & 0x200) != 0;
    bool is_user = (flags & 0x100) != 0;
    HANDLE root = is_user ? HKEY_CURRENT_USER_ : HKEY_LOCAL_MACHINE_;
    std::string cfg_pfx = is_cfg ? fmt("SYSTEM\\ControlSet001\\Hardware Profiles\\%04u\\System\\CurrentControlSet\\", profile ? (unsigned)profile : 1u) : "";
    std::string path;
    if (flags & 1 /* CM_REGISTRY_SOFTWARE */) {
        Info i; node_info(node_copy(ni), i);
        std::string pfx = is_cfg ? (cfg_pfx + "Control\\Class\\")
                        : is_user ? "System\\CurrentControlSet\\Control\\Class\\"
                        : "SYSTEM\\ControlSet001\\Control\\Class\\";
        path = pfx + guid_str(i.cls) + fmt("\\%04d", class_ordinal(ni));
    } else if (is_cfg) {
        path = cfg_pfx + "Enum\\" + node_copy(ni).id;
    } else if (is_user) {
        path = "System\\CurrentControlSet\\Enum\\" + node_copy(ni).id;
    } else {
        path = "SYSTEM\\ControlSet001\\Enum\\" + node_copy(ni).id + "\\Device Parameters";
    }
    LONG r = reg_open_or_create(root, path, access, disp == 1, key);
    return r == 0 ? CR_SUCCESS : r == 2 ? CR_NO_SUCH_REGISTRY_KEY : r == 5 ? CR_ACCESS_DENIED : CR_REGISTRY_ERROR;
}
static WINAPI CONFIGRET tt_CM_Open_DevNode_Key(DWORD dn, DWORD a, ULONG p, DWORD d, HANDLE *k, ULONG f) { return tt_CM_Open_DevNode_Key_Ex(dn, a, p, d, k, f, NULL); }

static WINAPI CONFIGRET tt_CM_Reenumerate_DevNode_Ex(DWORD dn, ULONG flags, HANDLE m)
{
    CM_LOCAL_ONLY(m);
    if (flags & ~7u /* CM_REENUMERATE_BITS */) return CR_INVALID_FLAG;
    if (node_of(dn) < 0) return CR_INVALID_DEVNODE;
    sync_nodes(true);
    return CR_SUCCESS;
}
static WINAPI CONFIGRET tt_CM_Reenumerate_DevNode(DWORD dn, ULONG flags) { return tt_CM_Reenumerate_DevNode_Ex(dn, flags, NULL); }

/* the interface's "Device Parameters" key: Control\DeviceClasses\{class}\##?#<path>\#\Device Parameters (the "#" key
 * is the empty reference string's), as SetupDiCreateDeviceInterfaceRegKey makes it; RegDisposition_OpenExisting (1)
 * fails with CR_NO_SUCH_REGISTRY_KEY until something created it. GameInput reads its per-device settings there.
 * Bug: missing; on i386 the import stub then returned without popping its arguments (GameInputRedist.dll jumped to 1). */
static WINAPI CONFIGRET tt_CM_Open_Device_Interface_Key_ExW(const WCHAR *path, DWORD access, DWORD disp, HANDLE *key, ULONG flags, HANDLE machine)
{
    if (!path || !key || !tt_mem_writable(key, sizeof *key)) return CR_INVALID_POINTER;
    *key = NULL;
    CM_LOCAL_ONLY(machine);
    if (flags) return CR_INVALID_FLAG;
    if (disp > 1) return CR_INVALID_DATA;
    std::string p8;
    if (!safe_probe_wstr(path, p8)) return CR_INVALID_POINTER;
    if (!valid_iface_path_syntax(p8)) return CR_INVALID_DATA;
    IfaceRef ir;
    if (!find_iface_ex(p8.c_str(), false, ir) && !find_iface_ex(p8.c_str(), true, ir)) return CR_NO_SUCH_DEVICE_INTERFACE;
    LONG r = reg_open_or_create(HKEY_LOCAL_MACHINE_, iface_reg_key_path(ir), access, disp == 1, key);
    return r == 0 ? CR_SUCCESS : r == 2 ? CR_NO_SUCH_REGISTRY_KEY : r == 5 ? CR_ACCESS_DENIED : CR_REGISTRY_ERROR;
}
static WINAPI CONFIGRET tt_CM_Open_Device_Interface_KeyW(const WCHAR *path, DWORD access, DWORD disp, HANDLE *key, ULONG flags)
{
    return tt_CM_Open_Device_Interface_Key_ExW(path, access, disp, key, flags, NULL);
}
static WINAPI CONFIGRET tt_CM_Open_Device_Interface_Key_ExA(const char *path, DWORD access, DWORD disp, HANDLE *key, ULONG flags, HANDLE machine)
{
    if (!path) { if (key && tt_mem_writable(key, sizeof *key)) *key = NULL; return CR_INVALID_POINTER; }
    std::string ps;
    bool oom = false;
    if (!tt_peek_guest_astr(path, ps, false, &oom)) return oom ? CR_OUT_OF_MEMORY : CR_INVALID_POINTER;
    if (ps.size() > (size_t)INT_MAX) return CR_OUT_OF_MEMORY;
    WCHAR *w = tt_acp2w(ps.data(), (int)ps.size());
    if (!w) return CR_OUT_OF_MEMORY;
    CONFIGRET r = tt_CM_Open_Device_Interface_Key_ExW(w, access, disp, key, flags, machine);
    free(w);
    return r;
}
static WINAPI CONFIGRET tt_CM_Open_Device_Interface_KeyA(const char *path, DWORD access, DWORD disp, HANDLE *key, ULONG flags)
{
    return tt_CM_Open_Device_Interface_Key_ExA(path, access, disp, key, flags, NULL);
}

/* CM_Connect_Machine: the local machine (NULL, "", its name with or without "\\\\") is the NULL handle every _Ex
 * function takes; another machine is CR_ACCESS_DENIED (no remote access since Windows 8) */
static CONFIGRET connect_machine(const std::string &name, HANDLE *m)
{
    if (!m || !tt_mem_writable(m, sizeof *m)) return CR_INVALID_POINTER;
    *m = NULL;
    return is_local_machine(name) ? CR_SUCCESS : CR_ACCESS_DENIED;
}
static WINAPI CONFIGRET tt_CM_Connect_MachineW(const WCHAR *name, HANDLE *m) { std::string s; if (!safe_probe_opt_wstr(name, s)) return CR_INVALID_POINTER; return connect_machine(s, m); }
static WINAPI CONFIGRET tt_CM_Connect_MachineA(const char *name, HANDLE *m) { std::string s; if (!safe_probe_opt_astr(name, s)) return CR_INVALID_POINTER; return connect_machine(s, m); }
static WINAPI CONFIGRET tt_CM_Disconnect_Machine(HANDLE m) { CM_LOCAL_ONLY(m); return CR_SUCCESS; }

void tt_devenum_delete_custom_devnode_prop(DWORD dn, const void *fmtid_16, DWORD pid)
{
    if (!fmtid_16) return;
    int ni = node_of(dn);
    if (ni < 0) return;
    DEVPROPKEY k{};
    memcpy(&k.fmtid, fmtid_16, sizeof(k.fmtid));
    k.pid = pid;
    tt::SysvScopedLock l(nodes_lock);
    auto it = dev_custom_props.find(ni);
    if (it != dev_custom_props.end()) {
        it->second.erase(k);
        if (it->second.empty()) dev_custom_props.erase(it);
    }
}

/* ================================================================== notifications */

namespace {
typedef DWORD (WINAPI *cm_cb)(HANDLE, void *, DWORD, void *, DWORD);
constexpr DWORD NOTIFY_MAGIC = 0x434d4e54;
struct Notif {
    DWORD magic;
    int type;                 /* 0 interface, 1 handle, 2 instance; 3: window iface, 4: service/handle, 5: window volume */
    bool all;
    GUID guid;
    std::string inst;
    int dev;                  /* handle filter: the HID device */
    int xjoy;                 /* handle filter: the XUSB device (its joystick id), -1 */
    void *ctx;
    cm_cb cb;
    HWND hwnd;
    bool dead;
    int busy;                 /* active CM callback invocations */
    int refs;                 /* pins keeping Notif alive across deliver() and remove_notif() waits */
    bool wide = true;         /* RegisterDeviceNotificationW (true) vs A (false) */
    DWORD unitmask = 0;       /* DBT_DEVTYP_VOLUME filter (0 = all drives) */
    uintptr_t handle_id = 0;  /* opaque monotonic HDEVNOTIFY ID (0 for CM_Register_Notification) */
    Notif *next_retired = nullptr;
};
pthread_mutex_t notif_lock = PTHREAD_MUTEX_INITIALIZER;
pthread_cond_t notif_cond = PTHREAD_COND_INITIALIZER;
std::vector<Notif *> notifs;
struct NotifList { std::vector<Notif *> v; std::string path; std::vector<uint8_t> data; NotifList *next_retired = nullptr; };
Notif *retired_notifs = nullptr;
NotifList *retired_notif_lists = nullptr;
static void devenum_drain_retired(void);
TT_RETIRE_DRAIN_HOOK(g_devenum_drain_hook, devenum_drain_retired)
void repush_retired_notifs(void *p)
{
    auto *list = static_cast<Notif *>(p);
    if (!list) return;
    Notif *tail = list;
    while (tail->next_retired) tail = tail->next_retired;
    {
        tt::PlainLock l(notif_lock);
        tail->next_retired = retired_notifs;
        __atomic_store_n(&retired_notifs, list, __ATOMIC_RELEASE);
    }
    tt_retire_drain_mark(&g_devenum_drain_hook);
}
void repush_retired_notif_lists(void *p)
{
    auto *list = static_cast<NotifList *>(p);
    if (!list) return;
    NotifList *tail = list;
    while (tail->next_retired) tail = tail->next_retired;
    {
        tt::PlainLock l(notif_lock);
        tail->next_retired = retired_notif_lists;
        __atomic_store_n(&retired_notif_lists, list, __ATOMIC_RELEASE);
    }
    tt_retire_drain_mark(&g_devenum_drain_hook);
}
void drain_retired_notifs()
{
    if (__builtin_expect(!__atomic_load_n(&retired_notifs, __ATOMIC_ACQUIRE) &&
                         !__atomic_load_n(&retired_notif_lists, __ATOMIC_ACQUIRE), 1)) return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
        tt_retire_drain_mark(&g_devenum_drain_hook);
        return;
    }
    tt::UnwindUndo repush_n(nullptr, repush_retired_notifs, /*at_end=*/true);
    tt::UnwindUndo repush_l(nullptr, repush_retired_notif_lists, /*at_end=*/true);
    Notif *list = nullptr;
    NotifList *llist = nullptr;
    {
        tt::SysvScopedLock l(notif_lock);
        list = retired_notifs;
        __atomic_store_n(&retired_notifs, (Notif *)nullptr, __ATOMIC_RELEASE);
        repush_n.held(list);
        llist = retired_notif_lists;
        __atomic_store_n(&retired_notif_lists, (NotifList *)nullptr, __ATOMIC_RELEASE);
        repush_l.held(llist);
    }
    while (list) {
        Notif *cur = list;
        {
            tt::NoStop ns;
            list = cur->next_retired;
            repush_n.held(list);
            cur->next_retired = nullptr;
        }
        delete cur;
    }
    repush_n.end();
    while (llist) {
        NotifList *cur = llist;
        {
            tt::NoStop ns;
            llist = cur->next_retired;
            repush_l.held(llist);
            cur->next_retired = nullptr;
        }
        delete cur;
    }
    repush_l.end();
}
constexpr uintptr_t DEVNOTIFY_ID_BASE = 0x444E0001u;
uintptr_t next_devnotify_id = DEVNOTIFY_ID_BASE;   /* atomic; +4 per registration, eliminates raw-ptr ABA */
DWORD watcher_tid;            /* atomic */
bool watcher_started;         /* atomic */
pthread_once_t baseline_once = PTHREAD_ONCE_INIT;
int kick_fd = -1;             /* atomic: written by tt_devenum_kick, read by the watcher */

bool is_retired_devnotify_id(HANDLE h)
{
    uintptr_t id = (uintptr_t)h;
    uintptr_t cur = __atomic_load_n(&next_devnotify_id, __ATOMIC_ACQUIRE);
    return id >= DEVNOTIFY_ID_BASE && id < cur && ((id - DEVNOTIFY_ID_BASE) & 3u) == 0;
}

struct DEV_BROADCAST_VOLUME_ {
    DWORD dbcv_size;
    DWORD dbcv_devicetype;
    DWORD dbcv_reserved;
    DWORD dbcv_unitmask;
    WORD dbcv_flags;
    WORD dbcv_pad;
};
static_assert(sizeof(DEV_BROADCAST_VOLUME_) == 20, "DEV_BROADCAST_VOLUME layout");

struct MountVol {
    std::string target;
    int letter = -1;          /* 0..25 (A..Z) */
    WORD flags = 0;           /* 0 or DBTF_MEDIA (1) */
    bool auto_link = false;   /* true if we created dosdevices/<letter>: */
};
pthread_mutex_t mount_lock = PTHREAD_MUTEX_INITIALIZER;
std::map<std::string, MountVol> known_mounts;
bool mounts_initialized = false;
bool mounts_fed = false;   /* the test hook gives the mounts (TitaniaDevNotifyTestMount): the real ones no longer count */

std::string unescape_mountinfo(const std::string &s)
{
    std::string out;
    out.reserve(s.size());
    for (size_t i = 0; i < s.size(); i++) {
        if (s[i] == '\\' && i + 3 < s.size() &&
            s[i + 1] >= '0' && s[i + 1] <= '3' &&
            s[i + 2] >= '0' && s[i + 2] <= '7' &&
            s[i + 3] >= '0' && s[i + 3] <= '7') {
            char c = (char)(((s[i + 1] - '0') << 6) | ((s[i + 2] - '0') << 3) | (s[i + 3] - '0'));
            out.push_back(c);
            i += 3;
        } else {
            out.push_back(s[i]);
        }
    }
    return out;
}

bool is_removable_mount(unsigned maj, unsigned min, const std::string &target,
                        const std::string &fstype, const std::string &source,
                        WORD *flags_out, bool synthetic)
{
    *flags_out = 0;
    if (target.empty() || target == "/") return false;
    auto has_prefix = [&](const char *p) { size_t n = strlen(p); return target.size() >= n && !target.compare(0, n, p) && (target.size() == n || target[n] == '/'); };
    if (has_prefix("/proc") || has_prefix("/sys") || has_prefix("/dev")) return false;
    if (has_prefix("/run") && !has_prefix("/run/media")) return false;
    if (fstype == "iso9660" || fstype == "udf") { *flags_out = 1 /* DBTF_MEDIA */; return true; }
    /* a USB hard disk is not "removable" (that is the medium): where desktops mount what the user plugs in, the plug counts */
    if (maj && (has_prefix("/run/media") || has_prefix("/media"))) {
        char *real = realpath(tt_fp::host_path(fmt("/sys/dev/block/%u:%u", maj, min).c_str()).c_str(), nullptr);
        bool is_usb = real && strstr(real, "/usb");
        free(real);
        if (is_usb) return true;
    }
    if (synthetic) {
        if (!source.compare(0, 7, "/dev/sr")) { *flags_out = 1 /* DBTF_MEDIA */; return true; }
        if (fstype == "vfat" || fstype == "exfat" || fstype == "ntfs" || fstype == "ntfs3" ||
            !source.compare(0, 7, "/dev/sd") || !source.compare(0, 11, "/dev/mmcblk"))
            return true;
        return false;
    }
    if (maj == 0) return false;
    char sys[96], val[8] = "";
    for (int up = 0; up < 2; up++) {
        snprintf(sys, sizeof(sys), "/sys/dev/block/%u:%u/%sremovable", maj, min, up ? "../" : "");
        int fd = tt_open_regular_ro(sys);
        if (fd < 0) continue;
        ssize_t n;
        do { n = read(fd, val, sizeof(val) - 1); } while (n < 0 && errno == EINTR);
        close(fd);
        if (n > 0 && val[0] == '1') return true;
        if (n > 0) break;
    }
    return false;
}

int find_or_assign_drive_letter(const std::string &target, bool allow_create, bool *auto_created,
                                const std::map<std::string, MountVol> &existing)
{
    *auto_created = false;
    bool has_prefix = tt_prefix[0] != 0;
    std::string dosdir;
    if (has_prefix) { dosdir = tt_prefix; dosdir += "/dosdevices"; }
    bool used[26] = {};
    used[2] = true;  /* C: */
    used[25] = true; /* Z: */
    for (const auto &kv : existing) {
        if (kv.second.letter >= 0 && kv.second.letter < 26) used[kv.second.letter] = true;
    }
    if (has_prefix) {
        std::string resolved;
        for (int i = 0; i < 26; i++) {
            if (i == 2 || i == 25) continue;
            std::string link = dosdir + "/" + (char)('a' + i) + ":";
            if (tt_readlink_str(link.c_str(), resolved)) {
                used[i] = true;
                if (target == resolved) return i;
            } else {
                struct stat st;
                if (lstat(link.c_str(), &st) == 0) used[i] = true;
            }
        }
    }
    if (!allow_create) return -1;
    for (int i = 3; i < 25; i++) {
        if (used[i]) continue;
        if (has_prefix) {
            std::string link = dosdir + "/" + (char)('a' + i) + ":";
            if (symlink(target.c_str(), link.c_str()) == 0) {
                *auto_created = true;
                return i;
            }
            if (errno == EEXIST) {
                std::string resolved;
                if (tt_readlink_str(link.c_str(), resolved) && target == resolved) return i;
                continue;   /* concurrently claimed by another process for a different target */
            }
        }
        return i;
    }
    return -1;
}

std::string read_fd_all(int fd, bool *ok_out = nullptr)
{
    std::string out;
    if (ok_out) *ok_out = false;
    if (lseek(fd, 0, SEEK_SET) < 0) return out;
    char buf[2048];
    for (;;) {
        ssize_t n = read(fd, buf, sizeof(buf));
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) return out;
        if (n == 0) break;
        size_t need = 0;
        if (__builtin_add_overflow(out.size(), (size_t)n, &need) || !tt::try_str_reserve(out, need)) {
            out.clear();
            return out;
        }
        out.append(buf, (size_t)n);
    }
    if (ok_out) *ok_out = true;
    return out;
}

/* the top-level windows of this process (every process has a watcher of its own) */
std::vector<HWND> own_windows()
{
    typedef BOOL (WINAPI *ew_t)(BOOL (WINAPI *)(HWND, LPARAM), LPARAM);
    typedef DWORD (WINAPI *wtp_t)(HWND, DWORD *);
    typedef DWORD (WINAPI *gcp_t)(void);
    const ew_t ew = (ew_t)DEVENUM_CACHED_BUILTIN("user32", "EnumWindows");
    const wtp_t wtp = (wtp_t)DEVENUM_CACHED_BUILTIN("user32", "GetWindowThreadProcessId");
    const gcp_t gcp = (gcp_t)DEVENUM_CACHED_BUILTIN("kernel32", "GetCurrentProcessId");
    struct EnumLocalCtx { std::vector<HWND> wins; wtp_t wtp; DWORD pid; } ectx{ {}, wtp, gcp ? gcp() : 0 };
    if (ew) ew([](HWND h, LPARAM lp) WINAPI -> BOOL {
        auto *c = (EnumLocalCtx *)lp;
        if (c->wtp && c->pid) {
            DWORD pid = 0;
            c->wtp(h, &pid);
            if (pid != c->pid) return TRUE;
        }
        c->wins.push_back(h);
        return TRUE;
    }, (LPARAM)&ectx);
    return ectx.wins;
}
/* a device came or went: sent without waiting for the windows, and without a lock of ours */
void send_devnodes_changed(HWND hwnd)
{
    typedef BOOL (WINAPI *snm_t)(HWND, UINT, WPARAM, LPARAM);
    const snm_t snm = (snm_t)DEVENUM_CACHED_BUILTIN("user32", "SendNotifyMessageW");
    if (snm) snm(hwnd, 0x0219 /* WM_DEVICECHANGE */, 0x0007 /* DBT_DEVNODES_CHANGED */, 0);
}

void deliver_volume_change(const std::map<WORD, DWORD> &arrived_by_flags,
                           const std::map<WORD, DWORD> &removed_by_flags)
{
    if (arrived_by_flags.empty() && removed_by_flags.empty()) return;
    std::vector<Notif *> reg_list;
    {
        tt::SysvScopedLock l(notif_lock);
        for (Notif *r : notifs) {
            if (!r->dead && r->type == 5) {
                if (!tt::try_vec_grow(reg_list, reg_list.size() + 1u)) break;
                r->refs++;
                reg_list.push_back(r);
            }
        }
    }
    typedef LRESULT (WINAPI *smto_t)(HWND, UINT, WPARAM, LPARAM, UINT, UINT, DWORD_PTR *);
    const smto_t smto = (smto_t)DEVENUM_CACHED_BUILTIN("user32", "SendMessageTimeoutW");

    std::vector<std::pair<HWND, DWORD>> targets;
    std::map<uintptr_t, size_t> target_idx;
    auto add_target = [&](HWND hwnd, DWORD mask) {
        if (!hwnd) return;
        auto it = target_idx.find((uintptr_t)hwnd);
        if (it == target_idx.end()) {
            target_idx[(uintptr_t)hwnd] = targets.size();
            targets.push_back({ hwnd, mask });
        } else {
            DWORD &cur = targets[it->second].second;
            cur = (cur == 0 || mask == 0) ? 0u : (cur | mask);
        }
    };
    for (HWND h : own_windows()) add_target(h, 0u);
    for (Notif *r : reg_list) {
        HWND hwnd = nullptr;
        DWORD mask = 0;
        {
            tt::SysvScopedLock l(notif_lock);
            if (!r->dead) { hwnd = r->hwnd; mask = r->unitmask; }
        }
        add_target(hwnd, mask);
    }
    if (smto) {
        tt::GuestScratch<DEV_BROADCAST_VOLUME_> vol;
        tt::UnwindUndo vol_undo(vol.heap ? (void *)vol.get() : nullptr, [](void *p) { if (p) tt_heap_free(p); });
        if (vol) {
            for (const auto &t : targets) {
                for (const auto &kv : arrived_by_flags) {
                    DWORD m = t.second ? (kv.second & t.second) : kv.second;
                    if (!m) continue;
                    *vol.get() = { sizeof(DEV_BROADCAST_VOLUME_), 2 /* DBT_DEVTYP_VOLUME */, 0, m, kv.first, 0 };
                    smto(t.first, 0x0219 /* WM_DEVICECHANGE */, 0x8000 /* DBT_DEVICEARRIVAL */,
                         (LPARAM)vol.get(), 2 /* SMTO_ABORTIFHUNG */, 2000, nullptr);
                }
                for (const auto &kv : removed_by_flags) {
                    DWORD m = t.second ? (kv.second & t.second) : kv.second;
                    if (!m) continue;
                    *vol.get() = { sizeof(DEV_BROADCAST_VOLUME_), 2 /* DBT_DEVTYP_VOLUME */, 0, m, kv.first, 0 };
                    smto(t.first, 0x0219 /* WM_DEVICECHANGE */, 0x8004 /* DBT_DEVICEREMOVECOMPLETE */,
                         (LPARAM)vol.get(), 2 /* SMTO_ABORTIFHUNG */, 2000, nullptr);
                }
            }
        }
        vol_undo.end();
    }
    for (const auto &t : targets) send_devnodes_changed(t.first);
    tt::SysvScopedLock l(notif_lock);
    for (Notif *r : reg_list) {
        r->refs--;
        if (r->dead && !r->refs && !r->busy) {
            auto it = std::find(notifs.begin(), notifs.end(), r);
            if (it != notifs.end()) notifs.erase(it);
            tt::kill_magic(r->magic);
            delete r;
        }
    }
}

void rescan_mounts_text(const std::string &text, bool notify, bool synthetic)
{
    std::map<std::string, WORD> current;
    size_t pos = 0;
    while (pos < text.size()) {
        size_t eol = text.find('\n', pos);
        if (eol == std::string::npos) eol = text.size();
        std::string line = text.substr(pos, eol - pos);
        pos = eol + 1;
        /* mountinfo: id parent major:minor root mount_point opts ... - fstype source super_opts */
        size_t sep = line.find(" - ");
        if (sep == std::string::npos) continue;
        unsigned id = 0, parent = 0, maj = 0, min = 0;
        char root_buf[256] = {}, mnt_buf[1024] = {};
        if (sscanf(line.c_str(), "%u %u %u:%u %255s %1023s", &id, &parent, &maj, &min, root_buf, mnt_buf) != 6)
            continue;
        char fs_buf[128] = {}, src_buf[512] = {};
        if (sscanf(line.c_str() + sep + 3, "%127s %511s", fs_buf, src_buf) < 1)
            continue;
        std::string target = unescape_mountinfo(mnt_buf);
        WORD fl = 0;
        if (is_removable_mount(maj, min, target, fs_buf, src_buf, &fl, synthetic))
            current[target] = fl;
    }

    std::map<WORD, DWORD> arrived_by_flags, removed_by_flags;
    bool should_notify = false;
    {
        tt::SysvScopedLock l(mount_lock);
        if (mounts_fed && !synthetic) return;
        bool was_init = mounts_initialized;
        mounts_initialized = true;
        should_notify = notify && was_init;

        for (auto it = known_mounts.begin(); it != known_mounts.end(); ) {
            if (current.find(it->first) == current.end()) {
                if (it->second.letter >= 0 && it->second.letter < 26)
                    removed_by_flags[it->second.flags] |= (1u << it->second.letter);
                if (it->second.auto_link && it->second.letter >= 0 && tt_prefix[0]) {
                    std::string link = std::string(tt_prefix) + "/dosdevices/" + (char)('a' + it->second.letter) + ":";
                    unlink(link.c_str());
                }
                it = known_mounts.erase(it);
            } else {
                ++it;
            }
        }
        for (const auto &kv : current) {
            if (known_mounts.find(kv.first) == known_mounts.end()) {
                bool auto_created = false;
                int letter = find_or_assign_drive_letter(kv.first, was_init, &auto_created, known_mounts);
                if (!tt::try_alloc_probe(sizeof(std::pair<const std::string, MountVol>) + kv.first.size() * 2u + 192u))
                    continue;
                MountVol mv;
                mv.target = kv.first;
                mv.letter = letter;
                mv.flags = kv.second;
                mv.auto_link = auto_created;
                known_mounts[kv.first] = std::move(mv);
                if (letter >= 0 && letter < 26)
                    arrived_by_flags[kv.second] |= (1u << letter);
            }
        }
    }
    if (should_notify && (!arrived_by_flags.empty() || !removed_by_flags.empty()))
        deliver_volume_change(arrived_by_flags, removed_by_flags);
}

void rescan_mounts_file(const char *path, bool notify, bool synthetic)
{
    int fd = tt_open_regular_ro(path);
    if (fd < 0) return;
    bool ok = false;
    std::string text = read_fd_all(fd, &ok);
    close(fd);
    if (ok) rescan_mounts_text(text, notify, synthetic);
}

/* deliver one event to the registrations that want it; runs on the watcher (a Windows thread) */
void deliver(const Node &n, bool arrival)
{
    drain_retired_notifs();
    const GUID *ic = iface_class(n);
    auto *list = new (std::nothrow) NotifList();
    if (!list) return;
    if (ic) list->path = iface_path(n);
    auto drop_refs = [](void *p) {
        if (!p) return;
        auto *nl = static_cast<NotifList *>(p);
        {
            tt::PlainLock l(notif_lock);
            for (Notif *r : nl->v) {
                r->refs--;
                if (r->dead && !r->refs && !r->busy) {
                    auto it = std::find(notifs.begin(), notifs.end(), r);
                    if (it != notifs.end()) notifs.erase(it);
                    tt::kill_magic(r->magic);
                    r->next_retired = retired_notifs;
                    __atomic_store_n(&retired_notifs, r, __ATOMIC_RELEASE);
                }
            }
            nl->next_retired = retired_notif_lists;
            __atomic_store_n(&retired_notif_lists, nl, __ATOMIC_RELEASE);
        }
        tt_retire_drain_mark(&g_devenum_drain_hook);
    };
    tt::UnwindUndo refs_unwind(nullptr, drop_refs, true);
    {
        tt::SysvScopedLock l(notif_lock);
        for (Notif *r : notifs)
            if (!r->dead) {
                if (!tt::try_vec_grow(list->v, list->v.size() + 1u)) break;
                r->refs++;
                list->v.push_back(r);
            }
        refs_unwind.held(list);
    }
    for (Notif *r : list->v) {
        auto &data = list->data;
        data.clear();
        auto with_string = [&](size_t off, const std::string &s) {
            data.assign(off + put_w(s, NULL, 0) * 2, 0);
            put_w(s, (WCHAR *)(data.data() + off), (DWORD)(data.size() - off) / 2);
        };
        tt::UnwindUndo busy_unwind(nullptr, [](void *p) {
            if (!p) return;
            Notif *nr = static_cast<Notif *>(p);
            tt::PlainLock l(notif_lock);
            if (!tt_unwind_ending) tt_pin_drop(nr);
            nr->busy--;
            pthread_cond_broadcast(&notif_cond);
        }, true);
        /* Check r->dead under notif_lock before each delivery so an unregistered callback is never called. */
        bool is_type3 = false, match = false, is_wide = false, skip = false;
        HWND hwnd = nullptr;
        {
            tt::SysvScopedLock l(notif_lock);
            if (r->dead || r->type == 4 || r->type == 5) {
                skip = true;
            } else if (r->type == 3) {
                is_type3 = true;
                match = ic && (r->all || tt_guid_eq(r->guid, *ic));
                hwnd = r->hwnd;
                is_wide = r->wide;
            } else if (!tt_pin_add(r)) {
                skip = true;
            } else {
                r->busy++;
                busy_unwind.held(r);
            }
        }
        if (skip) continue;
        if (is_type3) {
            if (match) {
                /* Do not hold r->busy across SendMessageTimeout: the UI thread's WM_DEVICECHANGE
                 * handler may call UnregisterDeviceNotification, which would otherwise deadlock 5s. */
                if (is_wide) {
                    with_string(28, list->path);
                } else {
                    data.assign(28 + list->path.size() + 1, 0);
                    memcpy(data.data() + 28, list->path.c_str(), list->path.size() + 1);
                }
                DWORD hdr[3] = { (DWORD)data.size(), 5, 0 };
                memcpy(data.data(), hdr, 12);
                memcpy(data.data() + 12, ic, 16);
                typedef LRESULT (WINAPI *smto_t)(HWND, UINT, WPARAM, LPARAM, UINT, UINT, DWORD_PTR *);
                const smto_t smto_w = (smto_t)DEVENUM_CACHED_BUILTIN("user32", "SendMessageTimeoutW");
                const smto_t smto_a = (smto_t)DEVENUM_CACHED_BUILTIN("user32", "SendMessageTimeoutA");
                smto_t fn = is_wide ? smto_w : smto_a;
                if (fn && !data.empty()) {
                    void *guest_buf = tt_heap_alloc(data.size(), false);
                    if (!guest_buf) continue;
                    memcpy(guest_buf, data.data(), data.size());
                    tt::UnwindUndo gb_undo(guest_buf, tt_heap_free);
                    fn(hwnd, 0x0219 /* WM_DEVICECHANGE */, arrival ? 0x8000 /* DBT_DEVICEARRIVAL */ : 0x8004 /* DBT_DEVICEREMOVECOMPLETE */,
                       (LPARAM)guest_buf, 2 /* SMTO_ABORTIFHUNG */, 5000, nullptr);
                    gb_undo.end();
                    tt_heap_free(guest_buf);
                }
            }
            continue;
        }
        auto invoke_cb = [&](DWORD action) {
            if (!tt_code_callable((const void *)r->cb) || data.empty()) return;
            void *gbuf = tt_heap_alloc(data.size(), false);
            if (!gbuf) return;
            memcpy(gbuf, data.data(), data.size());
            tt::UnwindUndo gb_undo(gbuf, tt_heap_free);
            { tt::AppCall app; r->cb((HANDLE)r, r->ctx, action, gbuf, (DWORD)data.size()); }
            gb_undo.end();
            tt_heap_free(gbuf);
        };
        if (r->type == 0 && ic && (r->all || tt_guid_eq(r->guid, *ic))) {
            with_string(24, list->path);
            *(DWORD *)data.data() = 0;
            memcpy(data.data() + 8, ic, 16);
            invoke_cb(arrival ? 0 /* DEVICEINTERFACEARRIVAL */ : 1 /* REMOVAL */);
        } else if (r->type == 2 && (r->all || !strcasecmp(r->inst.c_str(), n.id.c_str()))) {
            with_string(8, n.id);
            *(DWORD *)data.data() = 2;
            if (arrival) {
                invoke_cb(7 /* DEVICEINSTANCEENUMERATED */);
                bool alive;
                { tt::SysvScopedLock l(notif_lock); alive = !r->dead; }
                if (alive) invoke_cb(8 /* DEVICEINSTANCESTARTED */);
            } else {
                invoke_cb(9 /* DEVICEINSTANCEREMOVED */);
            }
        } else if (r->type == 1 && !arrival && ((n.kind == K_HID && n.dev == r->dev) || (n.kind == K_XUSB && r->xjoy >= 0 && n.dev == r->xjoy))) {
            data.assign(32, 0);
            *(DWORD *)data.data() = 1;
            invoke_cb(5 /* CM_NOTIFY_ACTION_DEVICEREMOVECOMPLETE */);
        }
        {
            tt::SysvScopedLock l(notif_lock);
            tt_pin_drop(r);
            r->busy--;
            pthread_cond_broadcast(&notif_cond);
            busy_unwind.end();
        }
    }
    {
        tt::SysvScopedLock l(notif_lock);
        for (Notif *r : list->v) {
            r->refs--;
            if (r->dead && !r->refs && !r->busy) {
                auto it = std::find(notifs.begin(), notifs.end(), r);
                if (it != notifs.end()) notifs.erase(it);
                tt::kill_magic(r->magic);
                delete r;
            }
        }
        refs_unwind.end();
    }
    delete list;
}

/* rescan and report what changed since the last report (other threads rescan too, so the
 * comparison is against what was reported, not against the tree before this scan) */
void rescan_and_notify(bool devices = false)   /* devices: a device that is no node of ours came or went as well */
{
    sync_nodes(true);
    std::vector<Node> gone, came;
    {
        tt::SysvScopedLock l(nodes_lock);
        for (auto &n : nodes) {
            /* the same node, but another connection: it went and came back meanwhile, what programs have open of it is dead */
            bool again = n.present && n.notified && n.noted_conn && n.conn != n.noted_conn;
            if (n.notified == n.present && !again) continue;
            if (again || !n.present) {
                if (!tt::try_vec_grow(gone, gone.size() + 1u) ||
                    !tt::try_alloc_probe(n.id.size() + n.custom_desc.size() + 64u)) break;
                gone.push_back(n);
                gone.back().present = false;
                if (again) gone.back().dev = n.noted_dev;
            }
            if (n.present) {
                if (!tt::try_vec_grow(came, came.size() + 1u) ||
                    !tt::try_alloc_probe(n.id.size() + n.custom_desc.size() + 64u)) break;
                came.push_back(n);
            }
            note(n);
        }
    }
    /* Microsoft, "Registering for device notification": every top-level window gets this without a registration. First: a window
     * below may let its message wait */
    if (devices || !gone.empty() || !came.empty()) for (HWND h : own_windows()) send_devnodes_changed(h);
    for (auto &n : gone) deliver(n, false);
    for (auto &n : came) deliver(n, true);
}
/* the state registrations start from */
void baseline()
{
    sync_nodes(true);
    {
        tt::SysvScopedLock l(nodes_lock);
        for (auto &n : nodes) note(n);
    }
    rescan_mounts_file("/proc/self/mountinfo", false, false);
}

/* what a batch of events says: a block or USB device, a hidraw or event node (IN_ATTRIB too: a program that looked for the device
 * before udev let the user open it has to look again) */
enum : unsigned { EV_BLOCK = 1, EV_INPUT = 2 };
int watch_nodes()   /* -1: no inotify instance left (the user's programs share 128) */
{
    int in = inotify_init1(IN_CLOEXEC | IN_NONBLOCK);
    if (in < 0) return -1;
    constexpr uint32_t what = IN_CREATE | IN_DELETE | IN_ATTRIB | IN_MOVED_TO | IN_MOVED_FROM;
    inotify_add_watch(in, tt_joy_dev_dir(), what);
    if (inotify_add_watch(in, tt_hid_dev_dir(), what) >= 0) {
        /* the tree from before the watch may be stale: dirty it first, so a sync_nodes that sees the
         * watcher active (and skips its TTL) still rescans once */
        __atomic_add_fetch(&sync_dirty_gen, 1, __ATOMIC_RELEASE);
        __atomic_store_n(&watcher_active, 1, __ATOMIC_RELEASE);
    }
    return in;
}
unsigned node_events(int in)
{
    char buf[2048] __attribute__((aligned(8)));
    unsigned got = 0;
    ssize_t r;
    do { r = read(in, buf, sizeof buf); } while (r < 0 && errno == EINTR);
    for (char *p = buf; p < buf + r; ) {
        struct inotify_event *e = (struct inotify_event *)p;
        /* a queue overflow lost events: rescan as if a node changed */
        if ((e->mask & IN_Q_OVERFLOW) || (e->len && (!strncmp(e->name, "hidraw", 6) || !strncmp(e->name, "event", 5)))) got = EV_INPUT;
        p += sizeof *e + e->len;
    }
    return got;
}
unsigned uevents(int &fd)   /* closes fd (-1) when it is of no more use */
{
    const unsigned r = tt_uevent_read(&fd, { "SUBSYSTEM=block", "SUBSYSTEM=usb", "SUBSYSTEM=hidraw", "SUBSYSTEM=input" });
    return (r & 3 ? EV_BLOCK : 0u) | (r & 12 ? EV_INPUT : 0u);
}

struct WatcherState { uintptr_t gen = 0; int in = -1, mount_fd = -1, nl_fd = -1; WatcherState *next_retired = nullptr; };
pthread_mutex_t watcher_state_lock = PTHREAD_MUTEX_INITIALIZER;
WatcherState *active_watcher = nullptr;
uintptr_t next_watcher_gen = 0;
bool watcher_needs_restart = false;
WatcherState *retired_watchers = nullptr;
void repush_retired_watchers(void *p)
{
    auto *list = static_cast<WatcherState *>(p);
    if (!list) return;
    WatcherState *tail = list;
    while (tail->next_retired) tail = tail->next_retired;
    WatcherState *h = __atomic_load_n(&retired_watchers, __ATOMIC_RELAXED);
    do { tail->next_retired = h; }
    while (!__atomic_compare_exchange_n(&retired_watchers, &h, list, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    tt_retire_drain_mark(&g_devenum_drain_hook);
}
void drain_retired_watchers()
{
    if (__builtin_expect(!__atomic_load_n(&retired_watchers, __ATOMIC_ACQUIRE), 1)) return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
        tt_retire_drain_mark(&g_devenum_drain_hook);
        return;
    }
    tt::UnwindUndo repush(nullptr, repush_retired_watchers, /*at_end=*/true);
    WatcherState *list = nullptr;
    {
        tt::NoStop ns;
        list = __atomic_exchange_n(&retired_watchers, (WatcherState *)nullptr, __ATOMIC_ACQ_REL);
        repush.held(list);
    }
    while (list) {
        WatcherState *cur = list;
        {
            tt::NoStop ns;
            list = cur->next_retired;
            repush.held(list);
            cur->next_retired = nullptr;
        }
        delete cur;
    }
    repush.end();
}
static void devenum_drain_retired(void)
{
    drain_retired_notifs();
    drain_retired_watchers();
}
void ensure_watcher();
void finish_watcher_state(WatcherState *ws)
{
    if (!ws) return;
    if (ws->nl_fd >= 0) close(ws->nl_fd);
    if (ws->mount_fd >= 0) close(ws->mount_fd);
    if (ws->in >= 0) close(ws->in);
    if (tt_unwind_ending || tt_nosuspend) {
        WatcherState *h = __atomic_load_n(&retired_watchers, __ATOMIC_RELAXED);
        do { ws->next_retired = h; }
        while (!__atomic_compare_exchange_n(&retired_watchers, &h, ws, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
        tt_retire_drain_mark(&g_devenum_drain_hook);
    } else {
        delete ws;
    }
}
void detach_active_watcher_locked(WatcherState *&ws, bool mark_restart)
{
    /* no more change events: back to sync_nodes' TTL before a new watcher can start */
    __atomic_store_n(&watcher_active, 0, __ATOMIC_RELEASE);
    __atomic_add_fetch(&sync_dirty_gen, 1, __ATOMIC_RELEASE);
    ws = active_watcher;
    active_watcher = nullptr;
    __atomic_store_n(&watcher_tid, 0, __ATOMIC_RELEASE);
    if (mark_restart && !tt_process_is_terminating())
        __atomic_store_n(&watcher_needs_restart, true, __ATOMIC_RELEASE);
    __atomic_store_n(&watcher_started, false, __ATOMIC_RELEASE);
}
void watcher_cleanup_unwind(void *p)
{
    uintptr_t gen = (uintptr_t)p;
    WatcherState *ws = nullptr;
    {
        tt::PlainLock l(watcher_state_lock);
        if (active_watcher && active_watcher->gen == gen)
            detach_active_watcher_locked(ws, true);
    }
    if (ws) finish_watcher_state(ws);
}

WINAPI DWORD watcher(void *)
{
    drain_retired_watchers();
    auto *ws = new (std::nothrow) WatcherState{};
    if (!ws) {
        __atomic_store_n(&watcher_tid, 0, __ATOMIC_RELEASE);
        __atomic_store_n(&watcher_started, false, __ATOMIC_RELEASE);
        return 0;
    }
    uintptr_t gen = __atomic_add_fetch(&next_watcher_gen, 1, __ATOMIC_RELAXED);
    if (!gen) gen = __atomic_add_fetch(&next_watcher_gen, 1, __ATOMIC_RELAXED);
    ws->gen = gen;
    tt::UnwindUndo restart_unwind((void *)1, [](void *) {
        if (!tt_process_is_terminating()) ensure_watcher();
    }, false);
    tt::UnwindUndo watch_unwind(nullptr, watcher_cleanup_unwind, true);
    {
        tt::SysvScopedLock l(watcher_state_lock);
        active_watcher = ws;
        __atomic_store_n(&watcher_needs_restart, false, __ATOMIC_RELEASE);
        __atomic_store_n(&watcher_tid, (DWORD)syscall(SYS_gettid), __ATOMIC_RELEASE);
        watch_unwind.held((void *)gen);
    }
    ws->in = watch_nodes();
    ws->mount_fd = tt_open_regular_ro("/proc/self/mountinfo");
    if (ws->mount_fd >= 0) {
        /* Initial drain clears Linux's mountinfo POLLPRI edge before the first poll(). */
        bool ok = false;
        std::string init_mounts = read_fd_all(ws->mount_fd, &ok);
        if (ok) rescan_mounts_text(init_mounts, true, false);
    }
    ws->nl_fd = tt_uevent_open();
    rescan_and_notify();   /* anything that changed between the registration and the watch */
    int kfd = __atomic_load_n(&kick_fd, __ATOMIC_ACQUIRE);
    for (;;) {
        /* (poll leaves out a descriptor of -1) */
        struct pollfd w[4] = { { ws->in, POLLIN, 0 }, { kfd, POLLIN, 0 }, { ws->mount_fd, POLLPRI | POLLERR, 0 }, { ws->nl_fd, POLLIN, 0 } };
        if (poll(w, 4, -1) < 0) { if (errno == EINTR) continue; break; }
        bool pads = false, mounts = false;
        if (w[1].revents & POLLIN) {   /* tt_devenum_kick */
            uint64_t v; ssize_t r;
            do { r = read(kfd, &v, sizeof v); } while (r < 0 && errno == EINTR);
            (void)r;
            pads = __atomic_exchange_n(&pads_kick, false, __ATOMIC_ACQ_REL);
            if (!pads) rescan_and_notify();   /* monitors changed */
        }
        if (w[2].revents & POLLNVAL) ws->mount_fd = -1;
        else if (w[2].revents & (POLLPRI | POLLERR)) mounts = true;
        if (w[3].revents & POLLNVAL) ws->nl_fd = -1;
        unsigned got = w[0].revents & POLLIN ? node_events(ws->in) : 0;
        if (ws->nl_fd >= 0 && (w[3].revents & (POLLIN | POLLERR | POLLHUP))) got |= uevents(ws->nl_fd) & (ws->in < 0 ? ~0u : (unsigned)EV_BLOCK);
        if ((got & EV_INPUT) || pads) {
            __atomic_add_fetch(&sync_dirty_gen, 1, __ATOMIC_RELEASE);
            /* udev sets permissions right after the node appears: let it, and gather the burst until 50 ms are quiet, for 500 ms at most
             * (bug: until the fourth wake-up; one plug makes a dozen, and gave several DBT_DEVNODES_CHANGED) */
            const uint64_t end = sync_now_ms() + 500;
            for (uint64_t now; (now = sync_now_ms()) < end && tt_poll_fd_eintr(ws->in >= 0 ? ws->in : ws->nl_fd, POLLIN, (int)std::min<uint64_t>(50, end - now)) > 0; )
                got |= ws->in >= 0 ? node_events(ws->in) : uevents(ws->nl_fd);
            if (ws->in < 0) ws->in = watch_nodes();   /* an instance may be free again */
            rescan_and_notify(got & EV_INPUT);
        }
        if ((mounts || (got & EV_BLOCK)) && ws->mount_fd >= 0) {
            bool ok = false;
            std::string cur = read_fd_all(ws->mount_fd, &ok);
            if (!ok) { int fd = ws->mount_fd; ws->mount_fd = -1; close(fd); }
            else rescan_mounts_text(cur, true, false);
        }
    }
    WatcherState *done_ws = nullptr;
    {
        tt::SysvScopedLock l(watcher_state_lock);
        if (active_watcher && active_watcher->gen == gen)
            detach_active_watcher_locked(done_ws, false);
        watch_unwind.end();
    }
    restart_unwind.end();
    if (done_ws) finish_watcher_state(done_ws);
    return 0;
}
static void reset_watcher_started(void *p)
{
    if (p) __atomic_store_n(&watcher_started, false, __ATOMIC_RELEASE);
}
/* (called without notif_lock) */
void ensure_watcher()
{
    if (__atomic_load_n(&watcher_started, __ATOMIC_ACQUIRE)) return;
    tt::UnwindUndo start_undo(nullptr, reset_watcher_started, /*at_end=*/true);
    {
        tt::NoStop ns;
        if (__atomic_exchange_n(&watcher_started, true, __ATOMIC_ACQ_REL)) return;
        start_undo.held(&watcher_started);
    }
    if (__atomic_load_n(&kick_fd, __ATOMIC_ACQUIRE) < 0) {
        int fd = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
        int neg = -1;
        if (fd >= 0 && !__atomic_compare_exchange_n(&kick_fd, &neg, fd, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
            close(fd);
    }
    DWORD err;   /* (not CreateThread: it calls a program's hook on ntdll!NtCreateThreadEx, which must not run in here) */
    HANDLE t = tt_thread_create_internal(0, watcher, nullptr, 0, nullptr, &err);
    if (t) {
        start_undo.end();
        if (tt_object *tobj = tt_handle_get(t, TT_OBJ_THREAD)) {
            tt_handle_close_if(t, tobj);
            tt_object_release(tobj);
        }
    } else {
        tt::NoStop ns;
        __atomic_store_n(&watcher_started, false, __ATOMIC_RELEASE);   /* the next call tries again */
        start_undo.end();
    }
}
Notif *add_notif(Notif *n)
{
    /* Run baseline() exactly once before any registration is added or watcher starts so concurrent
     * first callers cannot race and clobber n.notified after watcher begins. */
    pthread_once(&baseline_once, [] { baseline(); });
    {
        tt::SysvScopedLock l(notif_lock);
        if (!tt::try_vec_grow(notifs, notifs.size() + 1u)) return nullptr;
        notifs.push_back(n);
    }
    ensure_watcher();
    return n;
}
static void remove_notif_at_end(void *p)
{
    Notif *n = static_cast<Notif *>(p);
    if (!n) return;
    bool mark = false;
    {
        tt::PlainLock l(notif_lock);
        n->refs--;
        if (!n->busy && !n->refs) {
            tt::kill_magic(n->magic);
            n->next_retired = retired_notifs;
            __atomic_store_n(&retired_notifs, n, __ATOMIC_RELEASE);
            mark = true;
        }
    }
    if (mark) tt_retire_drain_mark(&g_devenum_drain_hook);
}
bool remove_notif(Notif *n)
{
    tt_undo_left();
    drain_retired_notifs();
    bool restart = false;
    bool need_drain = false;
    tt::UnwindUndo ref_undo(nullptr, remove_notif_at_end, /*at_end=*/true);
    {
        tt::SysvScopedLock l(notif_lock);
        auto it = std::find(notifs.begin(), notifs.end(), n);
        if (it == notifs.end() || n->magic != NOTIFY_MAGIC || n->dead) return false;
        n->dead = true;
        notifs.erase(it);
        {
            tt::NoStop ns;
            n->refs++;
            ref_undo.held(n);
        }
        /* wait for running callbacks, unless this fiber is inside one */
        while (n->busy > (int)tt_pin_count(n) && !tt_process_only_exiter())
            tt_cond_wait_look(&notif_cond, &notif_lock);
        {
            tt::NoStop ns;
            ref_undo.end();
            n->refs--;
            if (!n->busy && !n->refs) {
                tt::kill_magic(n->magic);
                n->next_retired = retired_notifs;
                __atomic_store_n(&retired_notifs, n, __ATOMIC_RELEASE);
                tt_retire_drain_mark(&g_devenum_drain_hook);
                need_drain = true;
            }
        }
        restart = !notifs.empty() && __atomic_load_n(&watcher_needs_restart, __ATOMIC_ACQUIRE);
    }
    if (need_drain) drain_retired_notifs();
    if (restart && !tt_process_is_terminating()) ensure_watcher();
    return true;
}
bool remove_notif_by_id(uintptr_t handle_id)
{
    tt_undo_left();
    drain_retired_notifs();
    bool restart = false;
    bool need_drain = false;
    tt::UnwindUndo ref_undo(nullptr, remove_notif_at_end, /*at_end=*/true);
    {
        tt::SysvScopedLock l(notif_lock);
        auto it = std::find_if(notifs.begin(), notifs.end(), [handle_id](const Notif *r) { return r->handle_id == handle_id; });
        if (it == notifs.end()) return false;
        Notif *n = *it;
        if (n->magic != NOTIFY_MAGIC || n->dead) return false;
        n->dead = true;
        notifs.erase(it);
        {
            tt::NoStop ns;
            n->refs++;
            ref_undo.held(n);
        }
        while (n->busy > (int)tt_pin_count(n) && !tt_process_only_exiter())
            tt_cond_wait_look(&notif_cond, &notif_lock);
        {
            tt::NoStop ns;
            ref_undo.end();
            n->refs--;
            if (!n->busy && !n->refs) {
                tt::kill_magic(n->magic);
                n->next_retired = retired_notifs;
                __atomic_store_n(&retired_notifs, n, __ATOMIC_RELEASE);
                tt_retire_drain_mark(&g_devenum_drain_hook);
                need_drain = true;
            }
        }
        restart = !notifs.empty() && __atomic_load_n(&watcher_needs_restart, __ATOMIC_ACQUIRE);
    }
    if (need_drain) drain_retired_notifs();
    if (restart && !tt_process_is_terminating()) ensure_watcher();
    return true;
}
}   /* namespace */

struct CM_NOTIFY_FILTER { DWORD cbSize, Flags; int FilterType; DWORD Reserved; union { GUID ClassGuid; HANDLE hTarget; WCHAR InstanceId[200]; } u; };
static WINAPI CONFIGRET tt_CM_Register_Notification(CM_NOTIFY_FILTER *f, void *ctx, cm_cb cb, HANDLE *out)
{
    if (!out || !tt_mem_writable(out, sizeof *out)) return CR_FAILURE;
    *out = NULL;
    if (!f || !cb || !tt_code_callable((const void *)cb)) return CR_INVALID_DATA;
    if (!tt_mem_readable(f, sizeof *f)) return CR_INVALID_DATA;
    CM_NOTIFY_FILTER fc;
    memcpy(&fc, f, sizeof fc);
    if (fc.cbSize != sizeof fc) return CR_INVALID_DATA;
    if (fc.Flags & ~3u) return CR_INVALID_FLAG;
    Notif *n = new (std::nothrow) Notif{ NOTIFY_MAGIC, fc.FilterType, false, {}, "", -1, -1, ctx, cb, NULL, false, 0, 0 };
    if (!n) return 0x00000002 /* CR_OUT_OF_MEMORY */;
    switch (fc.FilterType) {
    case 0: {
        n->all = fc.Flags & 1;
        GUID zero{};
        if (n->all && !tt_guid_eq(fc.u.ClassGuid, zero)) { delete n; return CR_INVALID_DATA; }
        if (!n->all) n->guid = fc.u.ClassGuid;
        want_iface_class(&n->guid, n->all);
        break;
    }
    case 1: {
        if (tt_is_pseudo_handle(fc.u.hTarget)) { delete n; return CR_INVALID_DATA; }
        tt::Ref o = tt::handle(fc.u.hTarget, 0);
        n->dev = o ? tt_hid_handle_dev(o.get()) : -1;
        n->xjoy = o ? tt_xusb_handle_joy(o.get()) : -1;
        if (!o) { delete n; return CR_INVALID_DATA; }
        break;
    }
    case 2: {
        n->all = fc.Flags & 2;
        if (!n->all) {
            WCHAR id[201]; memcpy(id, fc.u.InstanceId, sizeof fc.u.InstanceId); id[200] = 0;
            n->inst = w2s(id);
            if (n->inst.empty()) { delete n; return CR_INVALID_DATA; }
        }
        break;
    }
    default: delete n; return CR_INVALID_DATA;
    }
    Notif *added = add_notif(n);
    if (!added) { delete n; return CR_OUT_OF_MEMORY; }
    *out = (HANDLE)added;
    return CR_SUCCESS;
}
static WINAPI CONFIGRET tt_CM_Unregister_Notification(HANDLE h)
{
    if (!h) return CR_INVALID_DATA;
    if (!tt_mem_readable(h, sizeof(DWORD))) return CR_FAILURE;
    return remove_notif((Notif *)h) ? CR_SUCCESS : CR_INVALID_DATA;
}

/* user32: WM_DEVICECHANGE broadcasts of device interfaces & volumes to a window */
struct DEV_BROADCAST_DEVICEINTERFACE_ { DWORD dbcc_size, dbcc_devicetype, dbcc_reserved; GUID dbcc_classguid; };
static HANDLE register_device_notification(HANDLE recipient, void *filter, DWORD flags, bool wide)
{
    if (flags & ~0x5u) { tt_set_last_error(ERROR_INVALID_PARAMETER); return NULL; }
    bool is_service = (flags & 1 /* DEVICE_NOTIFY_SERVICE_HANDLE */) != 0;
    if (is_service) {
        if (!recipient || recipient == INVALID_HANDLE_VALUE) { tt_set_last_error(ERROR_INVALID_PARAMETER); return NULL; }
    } else {
        typedef BOOL (WINAPI *iw_t)(HWND);
        const iw_t is_win = (iw_t)DEVENUM_CACHED_BUILTIN("user32", "IsWindow");
        if (!recipient || (is_win && !is_win((HWND)recipient))) {
            tt_set_last_error(ERROR_INVALID_HANDLE);
            return NULL;
        }
    }
    NTSTATUS pst = 0;
    if (!filter || !tt_probe_read_range(filter, 12, &pst)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return NULL; }
    DWORD hdr[3]; memcpy(hdr, filter, sizeof hdr);
    DWORD sz = hdr[0], devtype = hdr[1];
    if (sz < 12 || !tt_probe_read_range(filter, sz, &pst)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER); return NULL;
    }
    uintptr_t hid = __atomic_fetch_add(&next_devnotify_id, 4u, __ATOMIC_ACQ_REL);
    Notif *n = new (std::nothrow) Notif{ NOTIFY_MAGIC, 3, false, {}, "", -1, -1, NULL, NULL, is_service ? NULL : (HWND)recipient, false, 0, 0, wide, 0, hid };
    if (!n) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    if (devtype == 5 /* DBT_DEVTYP_DEVICEINTERFACE */) {
        if (sz < sizeof(DEV_BROADCAST_DEVICEINTERFACE_)) { delete n; tt_set_last_error(ERROR_INVALID_DATA); return NULL; }
        n->all = (flags & 4 /* DEVICE_NOTIFY_ALL_INTERFACE_CLASSES */) != 0;
        DEV_BROADCAST_DEVICEINTERFACE_ dbi; memcpy(&dbi, filter, sizeof dbi);
        n->guid = dbi.dbcc_classguid;
        want_iface_class(&n->guid, n->all);
    } else if (devtype == 2 /* DBT_DEVTYP_VOLUME */) {
        if (sz < 18 /* offsetof(DEV_BROADCAST_VOLUME, dbcv_flags) + sizeof(WORD) */) {
            delete n; tt_set_last_error(ERROR_INVALID_DATA); return NULL;
        }
        DWORD unitmask = 0;
        memcpy(&unitmask, (const uint8_t *)filter + 12, sizeof(unitmask));
        n->type = 5;
        n->unitmask = unitmask;
    } else if (devtype == 6 /* DBT_DEVTYP_HANDLE */) {
        if (sz < (TT_64 ? 32u : 20u)) { delete n; tt_set_last_error(ERROR_INVALID_DATA); return NULL; }
        n->type = 4;   /* handle notifications: accepted */
    } else {
        delete n; tt_set_last_error(ERROR_INVALID_DATA); return NULL;
    }
    if (is_service) n->type = 4;   /* services get no window messages */
    if (!add_notif(n)) { delete n; tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    return (HANDLE)hid;
}
static WINAPI HANDLE tt_RegisterDeviceNotificationW(HANDLE recipient, void *filter, DWORD flags)
{
    return register_device_notification(recipient, filter, flags, true);
}
static WINAPI HANDLE tt_RegisterDeviceNotificationA(HANDLE recipient, void *filter, DWORD flags)
{
    return register_device_notification(recipient, filter, flags, false);
}
static WINAPI BOOL tt_UnregisterDeviceNotification(HANDLE h)
{
    if (!h) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (remove_notif_by_id((uintptr_t)h)) return TRUE;
    if (is_retired_devnotify_id(h)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    tt_set_last_error(tt_mem_readable(h, sizeof(DWORD)) ? ERROR_INVALID_HANDLE : 1066 /* ERROR_SERVICE_SPECIFIC_ERROR */);
    return FALSE;
}
/* Test-only hook (TITANIA_TEST_HOOKS=1): feed a synthetic mountinfo file through the real parser +
 * diff + WM_DEVICECHANGE volume dispatcher (NULL resets mount baseline). Hidden without TITANIA_TEST_HOOKS=1. */
static WINAPI BOOL tt_TitaniaDevNotifyTestMount(const char *mountinfo_path)
{
    const char *e = getenv("TITANIA_TEST_HOOKS");
    if (!e || e[0] != '1') { tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE; }
    {
        tt::SysvScopedLock l(mount_lock);
        mounts_fed = true;
    }
    if (!mountinfo_path) {
        tt::SysvScopedLock l(mount_lock);
        for (const auto &kv : known_mounts) {
            if (kv.second.auto_link && kv.second.letter >= 0 && tt_prefix[0]) {
                std::string link = std::string(tt_prefix) + "/dosdevices/" + (char)('a' + kv.second.letter) + ":";
                unlink(link.c_str());
            }
        }
        known_mounts.clear();
        mounts_initialized = false;
        return TRUE;
    }
    std::string path_snap;
    bool oom = false;
    if (!tt_peek_guest_astr(mountinfo_path, path_snap, false, &oom)) {
        tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    rescan_mounts_file(path_snap.c_str(), true, true);
    return TRUE;
}

#define CM_EXPORTS \
    TT_X(CMP_WaitNoPendingInstallEvents), \
    TT_X(CM_Get_Version), TT_X(CM_Get_Version_Ex), \
    TT_X(CM_Locate_DevNodeW), TT_X(CM_Locate_DevNodeA), TT_X(CM_Locate_DevNode_ExW), TT_X(CM_Locate_DevNode_ExA), \
    TT_X(CM_Create_DevNodeW), TT_X(CM_Create_DevNodeA), TT_X(CM_Create_DevNode_ExW), TT_X(CM_Create_DevNode_ExA), \
    TT_X(CM_Get_Parent), TT_X(CM_Get_Child), TT_X(CM_Get_Sibling), \
    TT_X(CM_Get_Parent_Ex), TT_X(CM_Get_Child_Ex), TT_X(CM_Get_Sibling_Ex), \
    TT_X(CM_Get_Depth), TT_X(CM_Get_Depth_Ex), \
    TT_X(CM_Get_Device_IDW), TT_X(CM_Get_Device_IDA), TT_X(CM_Get_Device_ID_ExW), TT_X(CM_Get_Device_ID_ExA), \
    TT_X(CM_Get_Device_ID_Size), TT_X(CM_Get_Device_ID_Size_Ex), \
    TT_X(CM_Get_Device_ID_List_SizeW), TT_X(CM_Get_Device_ID_List_SizeA), TT_X(CM_Get_Device_ID_List_Size_ExW), TT_X(CM_Get_Device_ID_List_Size_ExA), \
    TT_X(CM_Get_Device_ID_ListW), TT_X(CM_Get_Device_ID_ListA), TT_X(CM_Get_Device_ID_List_ExW), TT_X(CM_Get_Device_ID_List_ExA), \
    TT_X(CM_Get_DevNode_Status), TT_X(CM_Get_DevNode_Status_Ex), \
    TT_X(CM_Get_DevNode_PropertyW), TT_X(CM_Get_DevNode_Property_ExW), \
    TT_X(CM_Get_DevNode_Property_Keys), TT_X(CM_Get_DevNode_Property_Keys_Ex), \
    TT_X(CM_Get_DevNode_Registry_PropertyW), TT_X(CM_Get_DevNode_Registry_PropertyA), \
    TT_X(CM_Get_DevNode_Registry_Property_ExW), TT_X(CM_Get_DevNode_Registry_Property_ExA), \
    TT_X(CM_Set_DevNode_Registry_PropertyW), TT_X(CM_Set_DevNode_Registry_PropertyA), \
    TT_X(CM_Set_DevNode_Registry_Property_ExW), TT_X(CM_Set_DevNode_Registry_Property_ExA), \
    TT_X(CM_Get_DevNode_Custom_PropertyW), TT_X(CM_Get_DevNode_Custom_PropertyA), \
    TT_X(CM_Get_DevNode_Custom_Property_ExW), TT_X(CM_Get_DevNode_Custom_Property_ExA), \
    TT_X(CM_Get_Device_Interface_List_SizeW), TT_X(CM_Get_Device_Interface_List_SizeA), \
    TT_X(CM_Get_Device_Interface_List_Size_ExW), TT_X(CM_Get_Device_Interface_List_Size_ExA), \
    TT_X(CM_Get_Device_Interface_ListW), TT_X(CM_Get_Device_Interface_ListA), \
    TT_X(CM_Get_Device_Interface_List_ExW), TT_X(CM_Get_Device_Interface_List_ExA), \
    TT_X(CM_Get_Device_Interface_PropertyW), TT_X(CM_Get_Device_Interface_Property_ExW), \
    TT_X(CM_Get_Device_Interface_Property_KeysW), TT_X(CM_Get_Device_Interface_Property_Keys_ExW), \
    TT_X(CM_Get_Device_Interface_AliasW), TT_X(CM_Get_Device_Interface_AliasA), \
    TT_X(CM_MapCrToWin32Err), \
    TT_X(CM_Enumerate_Classes), TT_X(CM_Enumerate_Classes_Ex), \
    TT_X(CM_Enumerate_EnumeratorsW), TT_X(CM_Enumerate_EnumeratorsA), TT_X(CM_Enumerate_Enumerators_ExW), TT_X(CM_Enumerate_Enumerators_ExA), \
    TT_X(CM_Get_Class_Key_NameW), TT_X(CM_Get_Class_Key_NameA), TT_X(CM_Get_Class_Key_Name_ExW), TT_X(CM_Get_Class_Key_Name_ExA), \
    TT_X(CM_Get_Class_NameW), TT_X(CM_Get_Class_NameA), TT_X(CM_Get_Class_Name_ExW), TT_X(CM_Get_Class_Name_ExA), \
    TT_X(CM_Get_Class_PropertyW), TT_X(CM_Get_Class_Property_ExW), \
    TT_X(CM_Get_Class_Property_Keys), TT_X(CM_Get_Class_Property_Keys_Ex), \
    TT_X(CM_Get_Class_Registry_PropertyW), TT_X(CM_Get_Class_Registry_PropertyA), \
    TT_X(CM_Set_Class_Registry_PropertyW), TT_X(CM_Set_Class_Registry_PropertyA), \
    TT_X(CM_Open_Class_KeyW), TT_X(CM_Open_Class_KeyA), TT_X(CM_Open_Class_Key_ExW), TT_X(CM_Open_Class_Key_ExA), \
    TT_X(CM_Open_DevNode_Key), TT_X(CM_Open_DevNode_Key_Ex), \
    TT_X(CM_Reenumerate_DevNode), TT_X(CM_Reenumerate_DevNode_Ex), \
    TT_X(CM_Open_Device_Interface_Key_ExW), TT_X(CM_Open_Device_Interface_KeyW), TT_X(CM_Open_Device_Interface_KeyA), \
    TT_X(CM_Open_Device_Interface_Key_ExA), TT_X(CM_Connect_MachineW), TT_X(CM_Connect_MachineA), TT_X(CM_Disconnect_Machine), \
    TT_X(CM_Register_Notification), TT_X(CM_Unregister_Notification)

TT_EXPORTS("cfgmgr32", cfgmgr32, CM_EXPORTS)
TT_EXPORTS("setupapi", setupapi,
    TT_X(SetupDiGetClassDevsW), TT_X(SetupDiGetClassDevsA), TT_X(SetupDiGetClassDevsExW), TT_X(SetupDiGetClassDevsExA),
    TT_X(SetupDiCreateDeviceInfoList), TT_X(SetupDiCreateDeviceInfoListExW), TT_X(SetupDiCreateDeviceInfoListExA),
    TT_X(SetupDiDestroyDeviceInfoList), TT_X(SetupDiGetDeviceInfoListClass),
    TT_X(SetupDiGetDeviceInfoListDetailW), TT_X(SetupDiGetDeviceInfoListDetailA),
    TT_X(SetupDiCreateDeviceInfoW), TT_X(SetupDiCreateDeviceInfoA), TT_X(SetupDiDeleteDeviceInfo), TT_X(SetupDiRegisterDeviceInfo),
    TT_X(SetupDiSetSelectedDevice), TT_X(SetupDiGetSelectedDevice), TT_X(SetupDiRemoveDevice),
    TT_X(SetupDiEnumDeviceInfo), TT_X(SetupDiEnumDeviceInterfaces),
    TT_X(SetupDiCreateDeviceInterfaceW), TT_X(SetupDiCreateDeviceInterfaceA),
    TT_X(SetupDiDeleteDeviceInterfaceData), TT_X(SetupDiRemoveDeviceInterface),
    TT_X(SetupDiGetDeviceInterfaceDetailW), TT_X(SetupDiGetDeviceInterfaceDetailA),
    TT_X(SetupDiGetDeviceInstanceIdW), TT_X(SetupDiGetDeviceInstanceIdA),
    TT_X(SetupDiGetDeviceRegistryPropertyW), TT_X(SetupDiGetDeviceRegistryPropertyA),
    TT_X(SetupDiSetDeviceRegistryPropertyW), TT_X(SetupDiSetDeviceRegistryPropertyA),
    TT_X(SetupDiGetCustomDevicePropertyW), TT_X(SetupDiGetCustomDevicePropertyA),
    TT_X(SetupDiGetDevicePropertyW), TT_X(SetupDiSetDevicePropertyW), TT_X(SetupDiGetDevicePropertyKeys),
    TT_X(SetupDiGetDeviceInterfacePropertyW), TT_X(SetupDiSetDeviceInterfacePropertyW), TT_X(SetupDiGetDeviceInterfacePropertyKeys),
    TT_X(SetupDiGetClassPropertyW), TT_X(SetupDiGetClassPropertyExW),
    TT_X(SetupDiGetClassPropertyKeys), TT_X(SetupDiGetClassPropertyKeysExW),
    TT_X(SetupDiGetClassRegistryPropertyW), TT_X(SetupDiGetClassRegistryPropertyA),
    TT_X(SetupDiSetClassRegistryPropertyW), TT_X(SetupDiSetClassRegistryPropertyA),
    TT_X(SetupDiOpenDeviceInfoW), TT_X(SetupDiOpenDeviceInfoA),
    TT_X(SetupDiOpenDeviceInterfaceW), TT_X(SetupDiOpenDeviceInterfaceA), TT_X(SetupDiGetDeviceInterfaceAlias),
    TT_X(SetupDiOpenDevRegKey), TT_X(SetupDiCreateDevRegKeyW), TT_X(SetupDiCreateDevRegKeyA), TT_X(SetupDiDeleteDevRegKey),
    TT_X(SetupDiCreateDeviceInterfaceRegKeyW), TT_X(SetupDiCreateDeviceInterfaceRegKeyA),
    TT_X(SetupDiOpenDeviceInterfaceRegKey), TT_X(SetupDiDeleteDeviceInterfaceRegKey),
    TT_X(SetupDiOpenClassRegKey), TT_X(SetupDiOpenClassRegKeyExW), TT_X(SetupDiOpenClassRegKeyExA),
    TT_X(SetupDiBuildClassInfoList), TT_X(SetupDiBuildClassInfoListExW), TT_X(SetupDiBuildClassInfoListExA),
    TT_X(SetupDiClassGuidsFromNameW), TT_X(SetupDiClassGuidsFromNameA),
    TT_X(SetupDiClassGuidsFromNameExW), TT_X(SetupDiClassGuidsFromNameExA),
    TT_X(SetupDiClassNameFromGuidW), TT_X(SetupDiClassNameFromGuidA),
    TT_X(SetupDiClassNameFromGuidExW), TT_X(SetupDiClassNameFromGuidExA),
    TT_X(SetupDiGetClassDescriptionW), TT_X(SetupDiGetClassDescriptionA),
    TT_X(SetupDiGetClassDescriptionExW), TT_X(SetupDiGetClassDescriptionExA),
    TT_X(SetupDiGetINFClassW), TT_X(SetupDiGetINFClassA),
    TT_X(SetupDiInstallClassW), TT_X(SetupDiInstallClassA),
    TT_X(SetupDiGetClassBitmapIndex), TT_X(SetupDiLoadClassIcon), TT_X(SetupDiDrawMiniIcon),
    TT_X(SetupDiGetClassImageList), TT_X(SetupDiDestroyClassImageList), TT_X(SetupDiGetClassImageIndex),
    TT_X(SetupDiGetDeviceInstallParamsW), TT_X(SetupDiGetDeviceInstallParamsA),
    TT_X(SetupDiSetDeviceInstallParamsW), TT_X(SetupDiSetDeviceInstallParamsA),
    TT_X(SetupDiGetClassInstallParamsW), TT_X(SetupDiGetClassInstallParamsA),
    TT_X(SetupDiSetClassInstallParamsW), TT_X(SetupDiSetClassInstallParamsA),
    TT_X(SetupDiBuildDriverInfoList), TT_X(SetupDiDestroyDriverInfoList),
    TT_X(SetupDiEnumDriverInfoW), TT_X(SetupDiEnumDriverInfoA),
    TT_X(SetupDiGetDriverInfoDetailW), TT_X(SetupDiGetDriverInfoDetailA),
    TT_X(SetupDiGetSelectedDriverW), TT_X(SetupDiGetSelectedDriverA),
    TT_X(SetupDiSetSelectedDriverW), TT_X(SetupDiSetSelectedDriverA),
    TT_X(SetupDiSelectBestCompatDrv),
    TT_X(SetupDiInstallDevice), TT_X(SetupDiInstallDeviceInterfaces),
    TT_X(SetupDiInstallDriverFiles), TT_X(SetupDiRegisterCoDeviceInstallers),
    TT_X(SetupDiCallClassInstaller),
    TT_X(SetupDiAskForOEMDisk), TT_X(SetupDiCancelDriverInfoSearch),
    TT_X(SetupDiChangeState),
    { "SetupDiDeleteDeviceRegKey", (void *)tt_SetupDiDeleteDevRegKey },
    TT_X(SetupDiGetClassDevPropertySheetsW), TT_X(SetupDiGetClassDevPropertySheetsA),
    TT_X(SetupDiGetClassImageListExW), TT_X(SetupDiGetClassImageListExA),
    TT_X(SetupDiGetDriverInstallParamsW), TT_X(SetupDiGetDriverInstallParamsA),
    TT_X(SetupDiSetDriverInstallParamsW), TT_X(SetupDiSetDriverInstallParamsA),
    TT_X(SetupDiGetHwProfileFriendlyNameW), TT_X(SetupDiGetHwProfileFriendlyNameA),
    TT_X(SetupDiGetHwProfileFriendlyNameExW), TT_X(SetupDiGetHwProfileFriendlyNameExA),
    TT_X(SetupDiGetHwProfileList), TT_X(SetupDiGetHwProfileListExW), TT_X(SetupDiGetHwProfileListExA),
    TT_X(SetupDiGetWizardPage),
    TT_X(SetupDiInstallClassExW), TT_X(SetupDiInstallClassExA),
    TT_X(SetupDiMoveDuplicateDevice), TT_X(SetupDiSelectDevice), TT_X(SetupDiSelectOEMDrv),
    TT_X(SetupDiUnremoveDevice),
    TT_X(ExtensionPropSheetPageProc), TT_X(ShouldDeviceBeExcluded),
    CM_EXPORTS)
TT_EXPORTS("user32", devnotify,
    TT_X(RegisterDeviceNotificationW), TT_X(RegisterDeviceNotificationA), TT_X(UnregisterDeviceNotification),
    TT_X(TitaniaDevNotifyTestMount))

void tt_devnotify_window_destroyed(HWND hwnd)
{
    if (!hwnd) return;
    tt::SysvScopedLock l(notif_lock);
    for (auto it = notifs.begin(); it != notifs.end(); ) {
        Notif *r = *it;
        if ((r->type == 3 || r->type == 4 || r->type == 5) && r->hwnd == hwnd) {
            r->dead = true;
            it = notifs.erase(it);
            if (!r->busy && !r->refs) { tt::kill_magic(r->magic); delete r; }
        } else {
            ++it;
        }
    }
}

void tt_devenum_thread_exit(DWORD tid)
{
    if (__builtin_expect(!tid || (__atomic_load_n(&watcher_tid, __ATOMIC_ACQUIRE) != tid &&
                                  !__atomic_load_n(&watcher_needs_restart, __ATOMIC_ACQUIRE)), 1))
        return;
    WatcherState *ws = nullptr;
    bool restart = false;
    {
        tt::SysvScopedLock l(watcher_state_lock);
        if (active_watcher && __atomic_load_n(&watcher_tid, __ATOMIC_RELAXED) == tid) {
            detach_active_watcher_locked(ws, true);
            restart = true;
        } else if (!active_watcher && __atomic_load_n(&watcher_needs_restart, __ATOMIC_ACQUIRE)) {
            restart = true;
        }
    }
    if (ws) finish_watcher_state(ws);
    if (restart && !tt_process_is_terminating()) ensure_watcher();
}

void tt_devnotify_ensure_watcher(void)
{
    pthread_once(&baseline_once, [] { baseline(); });
    ensure_watcher();
}

/* monitors changed: let the watcher rescan and notify (callable from native threads) */
void tt_devenum_kick(void)
{
    __atomic_add_fetch(&sync_dirty_gen, 1, __ATOMIC_RELEASE);
    int fd = __atomic_load_n(&kick_fd, __ATOMIC_ACQUIRE);
    uint64_t one = 1;
    if (fd >= 0) {
        ssize_t r;
        do { r = write(fd, &one, 8); } while (r < 0 && errno == EINTR);
    }
}
