/* Stand-ins for tests/anticheat.sh, named and laid out like the real files but with nothing of them:
 *   ROLE 1  the game's own client DLL (EasyAntiCheat_x64.dll, BEClient_x64.dll): CreateGameClient returns 1
 *   ROLE 2  the Proton runtime's bridge (v2/lib64/easyanticheat_x64.dll): CreateGameClient returns 2;
 *           bridge_client() does what the real bridge's imports show it doing: the unix-library handshake
 *           (NtQueryVirtualMemory class 1000, ntdll's __wine_unix_call), its own module file name turned into a
 *           Linux path (kernel32's wine_get_unix_file_name), handed to the Linux half (tests/anticheat_unix.c),
 *           which loads the game's Linux library from that directory. */
#include <windows.h>

#if ROLE == 1
__declspec(dllexport) int CreateGameClient(void) { return 1; }
#else
typedef LONG NTSTATUS;
extern IMAGE_DOS_HEADER __ImageBase;
struct init_params { const char *dll_unix_path; int client_id; };
__declspec(dllexport) int CreateGameClient(void) { return 2; }
__declspec(dllexport) int bridge_client(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll"), k32 = GetModuleHandleA("kernel32.dll");
    NTSTATUS (WINAPI *NtQueryVirtualMemory)(HANDLE, const void *, int, void *, SIZE_T, SIZE_T *) = (void *)GetProcAddress(nt, "NtQueryVirtualMemory");
    NTSTATUS (WINAPI *unix_call)(UINT64, unsigned, void *) = (void *)GetProcAddress(nt, "__wine_unix_call");
    char *(__cdecl *get_unix)(const WCHAR *) = (void *)GetProcAddress(k32, "wine_get_unix_file_name");   /* cdecl in Wine */
    if (!NtQueryVirtualMemory || !unix_call || !get_unix) return -1;
    UINT64 handle = 0;
    NTSTATUS st = NtQueryVirtualMemory(GetCurrentProcess(), &__ImageBase, 1000, &handle, sizeof handle, NULL);
    if (st) return (int)st;
    WCHAR path[MAX_PATH];
    if (!GetModuleFileNameW((HMODULE)&__ImageBase, path, MAX_PATH)) return -2;
    struct init_params p = { get_unix(path), 0 };
    if (!p.dll_unix_path) return -3;
    st = unix_call(handle, 0, &p);
    HeapFree(GetProcessHeap(), 0, (void *)p.dll_unix_path);
    return st ? (int)st : p.client_id;
}
#endif
BOOL WINAPI DllMain(HINSTANCE h, DWORD reason, void *r) { (void)h; (void)reason; (void)r; return TRUE; }
