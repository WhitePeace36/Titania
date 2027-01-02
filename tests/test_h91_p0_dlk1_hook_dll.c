/* Companion DLL for tests/test_h91_p0_dlk1_1440.c (H91-DLK-02 multi-hook DLL unload SEH unwind). */
#include <windows.h>

static volatile LONG *g_detach_cnt;
static volatile LONG *g_raise_budget;
static volatile LONG *g_total_detaches;

__declspec(dllexport) void WINAPI h91_hook_cfg(volatile LONG *detach_cnt, volatile LONG *raise_budget, volatile LONG *total_detaches)
{
    g_detach_cnt = detach_cnt;
    g_raise_budget = raise_budget;
    g_total_detaches = total_detaches;
}

__declspec(dllexport) LRESULT CALLBACK h91_hook_proc(int code, WPARAM wp, LPARAM lp)
{
    return CallNextHookEx(NULL, code, wp, lp);
}

BOOL WINAPI DllMain(HINSTANCE inst, DWORD reason, LPVOID reserved)
{
    (void)inst;
    if (reason == DLL_PROCESS_DETACH && !reserved) {
        if (g_detach_cnt) InterlockedIncrement(g_detach_cnt);
        if (g_total_detaches) InterlockedIncrement(g_total_detaches);
        if (g_raise_budget) {
            if (InterlockedDecrement(g_raise_budget) >= 0)
                RaiseException(0xE0910002u, 0, 0, NULL);
        }
    }
    return TRUE;
}
