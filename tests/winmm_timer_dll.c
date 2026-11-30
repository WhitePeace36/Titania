/* winmm.exe's exit test (tests/winmm.c): a TIME_KILL_SYNCHRONOUS 1 ms timer whose callback is
 * running (and sleeping) when the process exits; DLL_PROCESS_DETACH kills it and sets another. */
#include <windows.h>
#include <mmsystem.h>
#include <stdio.h>

static UINT timer;
static HANDLE inside;

static void CALLBACK tick(UINT id, UINT msg, DWORD_PTR user, DWORD_PTR dw1, DWORD_PTR dw2)
{
    (void)id; (void)msg; (void)user; (void)dw1; (void)dw2;
    SetEvent(inside);
    Sleep(300);   /* ExitProcess comes while this runs */
}
__declspec(dllexport) BOOL start_timer(HANDLE ev)
{
    inside = ev;
    timer = timeSetEvent(1, 1, tick, 0, TIME_PERIODIC | TIME_KILL_SYNCHRONOUS);
    return timer != 0;
}
BOOL WINAPI DllMain(HINSTANCE h, DWORD reason, void *reserved)
{
    (void)h; (void)reserved;
    if (reason == DLL_PROCESS_DETACH && timer) {
        DWORD t0 = GetTickCount();
        UINT rc = timeKillEvent(timer);
        UINT again = timeSetEvent(10, 0, tick, 0, TIME_ONESHOT);   /* must not block either */
        if (again) timeKillEvent(again);
        printf("DETACH DONE kill=%u in %lu ms\n", rc, GetTickCount() - t0);
        fflush(stdout);
    }
    return TRUE;
}
