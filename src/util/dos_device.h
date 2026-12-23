/* dos_device.h: the answer of a Win32 call that changes or asks the namespace when it is given a device's name ("C:\dir\nul",
 * "con", "lpt1"; tt_path_device). The name means the device, never a host file of that name, which is neither made,
 * renamed nor deleted (review 100 R3). One error per call and device, as Windows 11 26100 gives them (run4 sweep116
 * devnames, run6 sweep119 devfile, run17 sweep215 devname, run18 sweep222 win32, move; COM and LPT recorded without such a port). */
#pragma once
#include "titania.h"
#include <string.h>

enum tt_device_call {
    TT_DEV_OPEN,       /* DeleteFile, RemoveDirectory, MoveFileEx from it */
    TT_DEV_ATTRS,      /* SetFileAttributes */
    TT_DEV_QUERY,      /* GetFileAttributesEx, the UCRT's _access */
    TT_DEV_MKDIR,      /* CreateDirectory */
    TT_DEV_ONTO,       /* MoveFileEx to it */
    TT_DEV_LINK,       /* CreateHardLink */
    TT_DEV_SYMLINK,    /* CreateSymbolicLink */
};
constexpr DWORD TT_DEV_DONE = 0xFFFFFFFF;   /* the call succeeds, makes nothing and leaves the last error alone */

/* 0: no device's name */
inline DWORD tt_device_error(const char *wpath, tt_device_call call)
{
    /* Not recorded, taken from AUX: PRN in the calls that make something. */
    static constexpr DWORD err[][4] = {
        /* NUL          CON  CONIN$       AUX, COMn, LPTn */
        { 87,          5,   5,           2 },
        { 1,           87,  1,           2 },
        { 87,          87,  1,           2 },
        { TT_DEV_DONE, 267, TT_DEV_DONE, 267 },
        { 183,         183, 183,         183 },
        { 17,          87,  17,          2 },
        { 1,           5,   5,           2 },
    };
    char dev[8];
    int kind = tt_path_device(wpath, dev);
    if (!kind) return 0;
    if (kind == TT_PATH_DEVICE_NODIR && call != TT_DEV_ONTO) return 3 /* ERROR_PATH_NOT_FOUND: "C:\missing\nul" */;
    return err[call][!strcmp(dev, "NUL") ? 0 : !strcmp(dev, "CON") ? 1 : !strncmp(dev, "CON", 3) ? 2 : 3];
}
