/* an installable driver for tests/winmm.c (OpenDriver/SendDriverMessage/CloseDriver): logs every message */
#include <windows.h>
#include <mmsystem.h>

static UINT log_msgs[64];
static LPARAM log_p1[64];
static volatile LONG log_n;
static volatile LONG fail_load;   /* DRV_LOAD signals load_event, waits 200 ms and fails */
static HANDLE load_event;
__declspec(dllexport) volatile LONG *DrvTestLog(UINT **msgs, LPARAM **p1) { *msgs = log_msgs; *p1 = log_p1; return &log_n; }
__declspec(dllexport) void DrvTestFailLoad(LONG on, HANDLE ev) { fail_load = on; load_event = ev; }

#define DRV_SLOW (DRV_USER + 1)       /* sets event p1, sleeps p2 ms */
#define DRV_SELFCLOSE (DRV_USER + 2)  /* the driver closes its own handle inside the message */

__declspec(dllexport) LRESULT WINAPI DriverProc(DWORD_PTR id, HDRVR h, UINT msg, LPARAM p1, LPARAM p2)
{
    LONG i = InterlockedIncrement(&log_n) - 1;
    if (i < 64) { log_msgs[i] = msg; log_p1[i] = msg == DRV_OPEN || msg == DRV_USER ? p1 : (LPARAM)id; }
    switch (msg) {
    case DRV_LOAD:
        if (!fail_load) return 1;
        SetEvent(load_event);
        Sleep(200);
        return 0;
    case DRV_OPEN: return p2 == 0xBAD ? 0 : 0x5000 + i + 1;   /* the driver ID */
    case DRV_USER: return (LRESULT)id;                        /* echo the ID */
    case DRV_SLOW: SetEvent((HANDLE)p1); Sleep((DWORD)p2); return 7;
    case DRV_SELFCLOSE: return CloseDriver(h, 0, 0) ? 42 : 0;
    default: return DefDriverProc(id, h, msg, p1, p2);
    }
}
