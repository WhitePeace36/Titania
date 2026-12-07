/* Helper DLL for tests/realgame_parity_463.c: exercises live PEB->Ldr EntryPoint & Flags
 * updates during DLL_PROCESS_ATTACH and InInitializationOrderModuleList attach/detach ordering. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stddef.h>
#include <string.h>

typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } USTR_;
typedef struct {
    LIST_ENTRY InLoadOrderLinks, InMemoryOrderLinks, InInitializationOrderLinks;
    PVOID DllBase, EntryPoint;
    ULONG SizeOfImage;
    USTR_ FullDllName, BaseDllName;
    ULONG Flags;
    USHORT LoadCount, TlsIndex;
    LIST_ENTRY HashLinks;
    ULONG TimeDateStamp;
} LDR_ENTRY_;
typedef struct {
    ULONG Length; BOOLEAN Initialized; PVOID SsHandle;
    LIST_ENTRY InLoadOrderModuleList, InMemoryOrderModuleList, InInitializationOrderModuleList;
} PEB_LDR_DATA_;

#define LDRP_IMAGE_DLL              0x00000004u
#define LDRP_ENTRY_PROCESSED        0x00004000u
#define LDRP_DONT_CALL_FOR_THREADS  0x00040000u
#define LDRP_PROCESS_ATTACH_CALLED  0x00080000u

static PEB_LDR_DATA_ *get_peb_ldr(void)
{
#ifdef _WIN64
    return *(PEB_LDR_DATA_ **)(__readgsqword(0x60) + 0x18);
#else
    return *(PEB_LDR_DATA_ **)(__readfsdword(0x30) + 0x0C);
#endif
}

static LDR_ENTRY_ *find_self_ldr(HINSTANCE h)
{
    PEB_LDR_DATA_ *ld = get_peb_ldr();
    if (!ld) return NULL;
    LIST_ENTRY *head = &ld->InLoadOrderModuleList;
    for (LIST_ENTRY *e = head->Flink; e && e != head; e = e->Flink) {
        LDR_ENTRY_ *le = (LDR_ENTRY_ *)((BYTE *)e - offsetof(LDR_ENTRY_, InLoadOrderLinks));
        if (le->DllBase == (PVOID)h) return le;
    }
    return NULL;
}

typedef void (WINAPI *order_cb_t)(int tag, DWORD reason);

static volatile LONG g_orig_attach = 0;
static volatile LONG g_orig_thread_attach = 0;
static volatile LONG g_orig_thread_detach = 0;
static volatile LONG g_orig_detach = 0;
static volatile LONG g_new_thread_attach = 0;
static volatile LONG g_new_thread_detach = 0;
static volatile LONG g_new_detach = 0;
static volatile ULONG g_flags_at_attach = 0;
static order_cb_t g_order_cb = NULL;
static int g_order_tag = 0;

static BOOL WINAPI DllMain2(HINSTANCE h, DWORD reason, LPVOID reserved)
{
    (void)h; (void)reserved;
    if (reason == DLL_THREAD_ATTACH) InterlockedIncrement(&g_new_thread_attach);
    else if (reason == DLL_THREAD_DETACH) InterlockedIncrement(&g_new_thread_detach);
    else if (reason == DLL_PROCESS_DETACH) InterlockedIncrement(&g_new_detach);
    return TRUE;
}

__declspec(dllexport) void *rg463_get_alt_entry(void) { return (void *)DllMain2; }
__declspec(dllexport) void rg463_get_counts(LONG out[8])
{
    out[0] = g_orig_attach;
    out[1] = g_orig_thread_attach;
    out[2] = g_orig_thread_detach;
    out[3] = g_orig_detach;
    out[4] = g_new_thread_attach;
    out[5] = g_new_thread_detach;
    out[6] = g_new_detach;
    out[7] = (LONG)g_flags_at_attach;
}
__declspec(dllexport) void rg463_set_order_cb(order_cb_t cb, int tag)
{
    g_order_cb = cb;
    g_order_tag = tag;
}

BOOL WINAPI DllMain(HINSTANCE h, DWORD reason, LPVOID reserved)
{
    (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) {
        InterlockedIncrement(&g_orig_attach);
        LDR_ENTRY_ *le = find_self_ldr(h);
        if (le) {
            g_flags_at_attach = le->Flags;
            char mode[32] = { 0 };
            if (GetEnvironmentVariableA("RG463_DLL_MODE", mode, sizeof mode) > 0) {
                if (!strcmp(mode, "rewrite_ep")) {
                    le->EntryPoint = (PVOID)DllMain2;
                } else if (!strcmp(mode, "clear_ep")) {
                    le->EntryPoint = NULL;
                } else if (!strcmp(mode, "set_no_threads")) {
                    le->Flags |= LDRP_DONT_CALL_FOR_THREADS;
                }
            }
        }
    } else if (reason == DLL_THREAD_ATTACH) {
        InterlockedIncrement(&g_orig_thread_attach);
        if (g_order_cb) g_order_cb(g_order_tag, reason);
    } else if (reason == DLL_THREAD_DETACH) {
        InterlockedIncrement(&g_orig_thread_detach);
        if (g_order_cb) g_order_cb(g_order_tag, reason);
    } else if (reason == DLL_PROCESS_DETACH) {
        InterlockedIncrement(&g_orig_detach);
        if (g_order_cb) g_order_cb(g_order_tag, reason);
    }
    return TRUE;
}
