/*
 * winusb.dll: user-mode access to USB devices bound to Microsoft's WinUSB driver.
 *
 * Windows: a program finds the device through its device interface class (SetupDi*), opens it with
 * CreateFile and passes that handle to WinUsb_Initialize, which asks the WinUSB driver for an
 * interface handle; every other WinUsb_* call works on that interface handle.
 *
 * Titania lists no device as bound to WinUSB (which devices use it is decided by their Windows INF
 * or Microsoft OS descriptors, which Titania does not have), so no handle a program can open is a
 * WinUSB device: WinUsb_Initialize fails as Windows does for a device of another driver
 * (ERROR_INVALID_FUNCTION, ERROR_INVALID_HANDLE for a handle that is not open), and as no interface
 * handle can exist, the calls that take one fail with ERROR_INVALID_HANDLE. The descriptor parsers
 * need no device and are real.
 */
#include "titania.h"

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
static_assert(sizeof(USB_CONFIGURATION_DESCRIPTOR) == 9 && sizeof(USB_INTERFACE_DESCRIPTOR) == 9 && sizeof(WINUSB_SETUP_PACKET) == 8, "usbspec.h layouts");
constexpr UCHAR USB_INTERFACE_DESCRIPTOR_TYPE = 4;

BOOL no_interface() { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }

/* the first descriptor of the type at or after start, inside [buf, buf + total) */
USB_COMMON_DESCRIPTOR *parse(void *buf, ULONG total, void *start, LONG type)
{
    uint8_t *b = (uint8_t *)buf, *p = (uint8_t *)start, *end = b + total;
    if (!b || !p || p < b) return nullptr;
    while (p + sizeof(USB_COMMON_DESCRIPTOR) <= end) {
        USB_COMMON_DESCRIPTOR *d = (USB_COMMON_DESCRIPTOR *)p;
        if (d->bDescriptorType == type) return d;
        if (!d->bLength) break;
        p += d->bLength;
    }
    return nullptr;
}

}   /* namespace */

static WINAPI BOOL tt_WinUsb_Initialize(HANDLE dev, void **iface)
{
    tt::Ref o = tt::handle(dev, 0);
    if (!o) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!iface) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    tt_set_last_error(ERROR_INVALID_FUNCTION);   /* not a WinUSB device: its driver rejects WinUSB's requests */
    return FALSE;
}
static WINAPI BOOL tt_WinUsb_Free(void *) { return no_interface(); }
static WINAPI BOOL tt_WinUsb_GetAssociatedInterface(void *, UCHAR, void **) { return no_interface(); }
static WINAPI BOOL tt_WinUsb_GetDescriptor(void *, UCHAR, UCHAR, USHORT, UCHAR *, ULONG, ULONG *) { return no_interface(); }
static WINAPI BOOL tt_WinUsb_QueryInterfaceSettings(void *, UCHAR, USB_INTERFACE_DESCRIPTOR *) { return no_interface(); }
static WINAPI BOOL tt_WinUsb_QueryDeviceInformation(void *, ULONG, ULONG *, void *) { return no_interface(); }
static WINAPI BOOL tt_WinUsb_SetCurrentAlternateSetting(void *, UCHAR) { return no_interface(); }
static WINAPI BOOL tt_WinUsb_GetCurrentAlternateSetting(void *, UCHAR *) { return no_interface(); }
static WINAPI BOOL tt_WinUsb_QueryPipe(void *, UCHAR, UCHAR, void *) { return no_interface(); }
static WINAPI BOOL tt_WinUsb_SetPipePolicy(void *, UCHAR, ULONG, ULONG, void *) { return no_interface(); }
static WINAPI BOOL tt_WinUsb_GetPipePolicy(void *, UCHAR, ULONG, ULONG *, void *) { return no_interface(); }
static WINAPI BOOL tt_WinUsb_ReadPipe(void *, UCHAR, UCHAR *, ULONG, ULONG *, void *) { return no_interface(); }
static WINAPI BOOL tt_WinUsb_WritePipe(void *, UCHAR, UCHAR *, ULONG, ULONG *, void *) { return no_interface(); }
static WINAPI BOOL tt_WinUsb_ControlTransfer(void *, WINUSB_SETUP_PACKET, UCHAR *, ULONG, ULONG *, void *) { return no_interface(); }
static WINAPI BOOL tt_WinUsb_ResetPipe(void *, UCHAR) { return no_interface(); }
static WINAPI BOOL tt_WinUsb_AbortPipe(void *, UCHAR) { return no_interface(); }
static WINAPI BOOL tt_WinUsb_FlushPipe(void *, UCHAR) { return no_interface(); }
static WINAPI BOOL tt_WinUsb_SetPowerPolicy(void *, ULONG, ULONG, void *) { return no_interface(); }
static WINAPI BOOL tt_WinUsb_GetPowerPolicy(void *, ULONG, ULONG *, void *) { return no_interface(); }
static WINAPI BOOL tt_WinUsb_GetOverlappedResult(void *, void *, DWORD *, BOOL) { return no_interface(); }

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
    if (!cfg) return nullptr;
    ULONG total = cfg->wTotalLength;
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
