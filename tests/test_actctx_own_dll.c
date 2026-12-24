/* test_actctx_own_dll.dll: no C runtime; its TLS callback and its DllMain call the program that has loaded it (own_note of test_actctx_1440.exe) */
#include <windows.h>
typedef BOOL (*note_t)(HINSTANCE dll, BOOL tls, DWORD reason);
static BOOL note(HINSTANCE h, BOOL tls, DWORD reason)
{
    const note_t to = (note_t)(void *)GetProcAddress(GetModuleHandleW(NULL), "own_note");
    return to ? to(h, tls, reason) : TRUE;
}
static void NTAPI tls_callback(void *h, DWORD reason, void *r) { (void)r; note(h, TRUE, reason); }
static const PIMAGE_TLS_CALLBACK callbacks[2] = { tls_callback, NULL };
static DWORD tls_slot;
static char tls_data[8] = "x";
const IMAGE_TLS_DIRECTORY _tls_used = { (ULONG_PTR)tls_data, (ULONG_PTR)(tls_data + sizeof tls_data), (ULONG_PTR)&tls_slot, (ULONG_PTR)callbacks, 0, 0 };
__declspec(dllexport) BOOL own_call(void) { return note(NULL, FALSE, 4); }
BOOL WINAPI DllMain(HINSTANCE h, DWORD reason, LPVOID r)
{
    (void)r;
    return note(h, FALSE, reason);
}
