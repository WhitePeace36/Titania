/* Synthetic Linux ELF .so mock fixtures for tests/test_p3_eac_battleye_1440.c (Phase 3.3 EAC + BattlEye bridges):
 *   ROLE 1: developer's opt-in Linux EAC client (easyanticheat_x64.so / easyanticheat_x86.so)
 *   ROLE 2: Proton EAC bridge Linux half (easyanticheat_x64.so / easyanticheat_x86.so inside runtime)
 *   ROLE 3: BattlEye Linux client (BEClient_x64.so / BEClient.so inside runtime root)
 *   ROLE 4: Proton BattlEye bridge Linux half (beclient_x64.so / beclient.so inside runtime)
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#if ROLE == 1
uint64_t eac_linux_handshake(uint64_t a, uint64_t b, uint64_t c, uint64_t d, uint64_t e, uint64_t f)
{
    return (a * 3ULL) ^ (b * 5ULL) ^ (c * 7ULL) ^ (d * 11ULL) ^ (e * 13ULL) ^ (f * 17ULL) ^ 0xEAC02026ULL;
}
#elif ROLE == 3
uint64_t be_linux_init(uint64_t seed)
{
    return (seed * 0x100000001B3ULL) ^ 0xBE11E4E0ULL;
}
#else
typedef int NTSTATUS;
typedef uint16_t WCHAR;
extern int __wine_dbg_output(const char *str);
extern NTSTATUS KeUserModeCallback(uint32_t id, const void *args, uint32_t len, void **ret, uint32_t *ret_len);
extern NTSTATUS ntdll_get_unix_file_name(const WCHAR *nt, char **unix_name, uint32_t disposition);
extern NTSTATUS ntdll_get_dos_file_name(const char *unix_name, WCHAR **dos, uint32_t disposition);

struct ac_bridge_args {
    uint64_t a, b, c, d, e, f;
    uint64_t result;
    uint64_t cb_out;
    uint64_t dll_unix_path;
    uint32_t do_cb;
    uint32_t cb_plain_ok;
    uint32_t bad_sym_status;
    uint32_t unix_api_ok;
};

#ifndef CLIENT_SO
#define CLIENT_SO "easyanticheat_x64.so"
#endif

static void *open_client_so(const struct ac_bridge_args *p)
{
#if ROLE == 4
    (void)p;
    const char *rt = getenv("PROTON_BATTLEYE_RUNTIME");
    if (!rt || !*rt) return NULL;
    size_t dlen = strlen(rt);
    char *so = malloc(dlen + 1 + sizeof CLIENT_SO);
    if (!so) return NULL;
    memcpy(so, rt, dlen);
    so[dlen] = '/';
    strcpy(so + dlen + 1, CLIENT_SO);
#else
    const char *dllp = (const char *)(uintptr_t)p->dll_unix_path;
    const char *slash = dllp ? strrchr(dllp, '/') : NULL;
    if (!slash) return NULL;
    size_t dlen = (size_t)(slash - dllp) + 1;
    char *so = malloc(dlen + sizeof CLIENT_SO);
    if (!so) return NULL;
    memcpy(so, dllp, dlen);
    strcpy(so + dlen, CLIENT_SO);
#endif
    void *lib = dlopen(so, RTLD_NOW | RTLD_LOCAL);
    free(so);
    return lib;
}

static NTSTATUS bridge_roundtrip(void *raw_args)
{
    struct ac_bridge_args *p = (struct ac_bridge_args *)raw_args;
    if (!p) return (NTSTATUS)0xC000000D;
    if (__wine_dbg_output("") != 0) return (NTSTATUS)0xC0000001;

    /* Verify ntdll_get_unix_file_name rejects an unreadable guest pointer safely without host fault */
    char *bad_u = NULL;
    NTSTATUS bad_st = ntdll_get_unix_file_name((const WCHAR *)(uintptr_t)0x1000, &bad_u, 1);
    int api_ok = (bad_st == (NTSTATUS)0xC0000005 && bad_u == NULL);

    void *lib = open_client_so(p);
    if (!lib) return (NTSTATUS)0xC0000135;

#if ROLE == 4
    uint64_t (*fn)(uint64_t) = (uint64_t (*)(uint64_t))dlsym(lib, "be_linux_init");
    if (!fn) return (NTSTATUS)0xC0000139;
    p->result = fn(p->a);
    /* Verify ntdll_get_dos_file_name round-trip on the runtime path */
    WCHAR *dos = NULL;
    if (ntdll_get_dos_file_name(getenv("PROTON_BATTLEYE_RUNTIME"), &dos, 1) == 0 && dos) {
        free(dos);
    } else {
        api_ok = 0;
    }
#else
    uint64_t (*fn)(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t) =
        (uint64_t (*)(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t))dlsym(lib, "eac_linux_handshake");
    if (!fn) return (NTSTATUS)0xC0000139;
    p->result = fn(p->a, p->b, p->c, p->d, p->e, p->f);
#endif
    p->unix_api_ok = (uint32_t)api_ok;

    if (p->do_cb) {
        uint64_t payload = p->result;
        void *ret = NULL;
        uint32_t ret_len = 0;
        NTSTATUS cst = KeUserModeCallback(0, &payload, (uint32_t)sizeof payload, &ret, &ret_len);
        if (cst != 0x00000042 || !ret || ret_len != sizeof(uint64_t)) return (NTSTATUS)0xC0000001;
        memcpy(&p->cb_out, ret, sizeof(uint64_t));
        NTSTATUS pst = KeUserModeCallback(1, NULL, 0, &ret, &ret_len);
        /* Also test out-of-range id overflow safety in KeUserModeCallback */
        NTSTATUS ost = KeUserModeCallback(0xFFFFFFFFu, NULL, 0, &ret, &ret_len);
        p->cb_plain_ok = (pst == 0x00001337 && ost == (NTSTATUS)0xC0000002) ? 1u : 0u;
    }
    return 0;
}

static NTSTATUS bridge_missing_sym(void *raw_args)
{
    struct ac_bridge_args *p = (struct ac_bridge_args *)raw_args;
    if (!p) return (NTSTATUS)0xC000000D;
    void *lib = open_client_so(p);
    if (!lib) return (NTSTATUS)0xC0000135;
    void *sym = dlsym(lib, "nonexistent_anticheat_symbol_1440");
    return sym ? 0 : (NTSTATUS)0xC0000139;   /* STATUS_ENTRYPOINT_NOT_FOUND */
}

typedef NTSTATUS (*unixlib_entry_t)(void *);
const unixlib_entry_t __wine_unix_call_funcs[] = {
    bridge_roundtrip,
    bridge_missing_sym,
    NULL,   /* Explicit NULL slot: unix_call_dispatcher must return STATUS_NOT_IMPLEMENTED without faulting */
};
#endif
