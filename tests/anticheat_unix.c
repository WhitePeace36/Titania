/* The Linux files of tests/anticheat.sh's stand-ins (see tests/anticheat_dll.c):
 *   ROLE 1  the Linux client library the game developer ships next to the Windows DLL (the opt-in)
 *   ROLE 2  the EAC bridge's Linux half: like the real one it needs "ntdll.so" but none of its symbols, exports
 *           __wine_unix_call_funcs and dlopens the game's library next to the path it is given.
 *   ROLE 3  the BattlEye bridge's Linux half: like the real one it loads the client library from the directory
 *           PROTON_BATTLEYE_RUNTIME names in the Linux environment and uses ntdll.so's __wine_dbg_output. */
#include <dlfcn.h>
#include <stdlib.h>
#include <string.h>

#if ROLE == 1
int fake_eac_client(void) { return 77; }
#else
#ifndef CLIENT_SO
#define CLIENT_SO "easyanticheat_x64.so"
#endif
struct init_params { const char *dll_unix_path; int client_id; };
static int init(void *args)
{
    struct init_params *p = args;
#if ROLE == 3
    extern int __wine_dbg_output(const char *str);
    const char *rt = getenv("PROTON_BATTLEYE_RUNTIME");
    if (!rt) return 0xC0000034;
    if (__wine_dbg_output("") != 0) return 0xC0000001;
    size_t dir = strlen(rt);
    char *so = malloc(dir + 1 + sizeof CLIENT_SO);
    memcpy(so, rt, dir);
    so[dir] = '/';
    strcpy(so + dir + 1, CLIENT_SO);
#else
    const char *slash = p->dll_unix_path ? strrchr(p->dll_unix_path, '/') : NULL;
    if (!slash) return 0xC000003A;
    size_t dir = (size_t)(slash - p->dll_unix_path) + 1;
    char *so = malloc(dir + sizeof CLIENT_SO);
    memcpy(so, p->dll_unix_path, dir);
    strcpy(so + dir, CLIENT_SO);
#endif
    void *lib = dlopen(so, RTLD_NOW | RTLD_LOCAL);
    free(so);
    if (!lib) return 0xC0000135;
    int (*client)(void) = (int (*)(void))dlsym(lib, "fake_eac_client");
    if (!client) return 0xC0000139;
    p->client_id = client();
    return 0;
}
typedef int (*unixlib_entry_t)(void *);
const unixlib_entry_t __wine_unix_call_funcs[] = { init };
#endif
