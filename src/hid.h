/*
 * HID devices (src/hid.cpp) as seen by device enumeration (src/devenum.cpp: setupapi, cfgmgr32).
 *
 * A device is a Linux hidraw node. Windows splits a device with several top-level collections into
 * one HID device per collection ("&Col01", "&Col02"), each with its own preparsed data; so does
 * Titania. Device records are never freed (pointers stay valid); `present` drops when the hidraw
 * node goes away and a reconnect on the same port brings the same record back.
 */
#pragma once
#include "titania.h"

struct tt_hid_coll {
    uint8_t *pp;                 /* preparsed data in the Windows layout ("HidP KDR") */
    uint32_t pp_len;
    uint16_t usage_page, usage;
    uint16_t len[3];             /* input/output/feature report byte length (with the report ID byte) */
    uint16_t rlen[3][256];       /* per-report-ID byte length (with the report ID byte), 0 if absent */
    uint8_t ids[3][32];          /* report IDs of this collection, per report type (bitset) */
};

struct tt_hid_dev {
    char sysname[32];            /* "hidraw3" */
    char node[512];              /* device node to open */
    char syspath[512];           /* resolved sysfs directory of the HID device */
    uint16_t bus, vid, pid, ver;
    int iface;                   /* USB interface number, -1 when unknown */
    int num_ifaces;              /* interfaces of the USB device (composite when > 1), 0 when unknown */
    uint8_t if_class[3];         /* bInterfaceClass/SubClass/Protocol */
    char name[128], manufacturer[128], product[128], serial[128];
    uint32_t hash;               /* of the physical position (USB port path), for instance IDs */
    uint32_t usb_hash;           /* of the USB device (shared by its interfaces), container ID */
    bool numbered;               /* the device uses report IDs */
    bool present;
    bool evdev;                  /* a controller without a hidraw node (tt_hid_pads): no node, no syspath */
    bool eacces_logged;          /* already logged EACCES/EPERM at tt_debug >= 1 for current node */
    int ncoll;
    tt_hid_coll *coll;
};

/* rescan sysfs; returns the device count. tt_hid_get() returns NULL past the end. Records are stable. */
int tt_hid_refresh(void);
tt_hid_dev *tt_hid_get(int i);
int tt_hid_count(void);
inline bool tt_hid_present(const tt_hid_dev *d) { return d && __atomic_load_n(&d->present, __ATOMIC_ACQUIRE); }
bool tt_hid_copy_node(int i, char *out, size_t out_sz, bool *present = nullptr);
/* the dev/coll a CreateFile path names ("\\?\hid#..."); implemented by devenum.cpp */
bool tt_hid_path_lookup(const char *path, int *dev, int *coll);
/* devenum.cpp: a controller's HID device (index) and its game collection; false: it has none */
struct tt_joy_info;
bool tt_joy_hid_coll(const tt_joy_info *j, int *dev, int *coll);
/* a controller without a hidraw node: its usage (generic desktop: gamepad or joystick), and the collection of the report descriptor made
 * for it (out->pp: malloc) */
struct tt_joy_layout;
uint16_t tt_hid_pad_usage(const tt_joy_info *j);
bool tt_hid_describe_pad(uint16_t usage, const tt_joy_layout &l, tt_hid_coll *out);
/* the controllers without a usable hidraw game collection there are now, as HID devices beside those of tt_hid_refresh:
 * dev[i] is the index of pads[i], -1 if programs are not to see its HID side; every other such device is no longer present.
 * hash, container: as in tt_hid_dev; raw_hid: paired hidraw index for sysfs metadata fallback, or -1 */
struct tt_hid_pad { const tt_joy_info *joy; uint32_t hash, container; int raw_hid; };
inline void tt_hid_pad_ids(const tt_hid_dev *raw, uint16_t j_vid, uint16_t j_pid, uint16_t j_ver,
                           uint16_t *vid, uint16_t *pid, uint16_t *ver)
{
    bool has_raw = raw && (raw->vid || raw->pid);
    if (vid) *vid = has_raw ? raw->vid : j_vid;
    if (pid) *pid = has_raw ? raw->pid : j_pid;
    if (ver) *ver = has_raw ? raw->ver : j_ver;
}
void tt_hid_pads(const tt_hid_pad *pads, int n, int *dev);
/* the input reports of a device beside the handles (raw input): opens its node for reading (-1: errno); then, whenever it can be
 * read, one report of the collection as ReadFile gives it, c.len[0] bytes into buf (TT_HID_REPORT_MAX bytes). 0: another
 * collection's report, -1: unplugged */
#define TT_HID_REPORT_MAX (65536 + 1)
int tt_hid_open_node(int dev);
int tt_hid_read_node(int fd, int dev, const tt_hid_coll &c, uint8_t *buf);
/* directory watched for hotplug (the /dev of the HID root) */
const char *tt_hid_dev_dir(void);
/* xinput.cpp: the directory with the event nodes (/dev/input, or TITANIA_INPUT_DIR) */
const char *tt_joy_dev_dir(void);

/* file handles (file.cpp / iocp.cpp / misc.cpp hooks) */
HANDLE tt_hid_open(const char *path, DWORD access, DWORD flags);           /* NULL: not a HID path */
BOOL tt_hid_read(tt_object *o, void *buf, DWORD n, DWORD *nread, void *ov);
BOOL tt_hid_write(tt_object *o, const void *buf, DWORD n, DWORD *written, void *ov);
BOOL tt_hid_ioctl(tt_object *o, DWORD code, void *in, DWORD in_len, void *out, DWORD out_len, DWORD *ret, void *ov);
bool tt_hid_cancel(tt_object *o, void *ov, tt_thread *only = nullptr, bool syncs = false);   /* false when nothing matched; syncs: synchronous reads too */
bool tt_hid_cancel_sync(uint64_t thread);                                  /* CancelSynchronousIo (a thread's serial) */
void tt_hid_thread_gone(uint64_t thread);                                  /* the thread ended: its reads are cancelled */
void tt_hid_release(tt_object *o);
int tt_hid_handle_dev(tt_object *o);                                       /* device index of a HID handle */
/* XUSB devices (src/xusb.cpp): XInput pads as the XUSB driver shows them; devenum.cpp lists their interface */
bool tt_xusb_path_lookup(const char *path, uint32_t *joy);                 /* devenum.cpp: a present XUSB interface */
HANDLE tt_xusb_open(const char *path, DWORD access, DWORD flags);          /* NULL: not an XUSB path */
BOOL tt_xusb_ioctl(tt_object *o, DWORD code, void *in, DWORD in_len, void *out, DWORD out_len, DWORD *ret, void *ov);
bool tt_xusb_cancel(tt_object *o, void *ov, tt_thread *only = nullptr, bool syncs = false);   /* syncs: synchronous waits too */
bool tt_xusb_cancel_sync(uint64_t thread);                                 /* CancelSynchronousIo (a thread's serial) */
void tt_xusb_thread_gone(uint64_t thread);                                 /* the thread ended: its requests are cancelled */
bool tt_xusb_nt_ioctl(tt_object *o, DWORD code, void *in, DWORD in_len, void *out, DWORD out_len, void *io, tt_object *ev,
                      void (WINAPI *apc)(void *, void *, ULONG), void *apc_ctx, DWORD *n, bool *pending);   /* overlapped handles */
void tt_xusb_release(tt_object *o);
int tt_xusb_handle_joy(tt_object *o);                                      /* joystick id of an XUSB handle, -1 */
