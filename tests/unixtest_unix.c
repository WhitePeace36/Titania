/* The Linux half of tests/unixtest_pe.c: a Wine-style unix library (built like Proton's lsteamclient.so:
 * DT_NEEDED ntdll.so, __wine_unix_call_funcs, Linux calling convention) that uses the host functions. */
#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

typedef int NTSTATUS;
typedef uint16_t WCHAR;
extern NTSTATUS NtClose(void *h);
extern void *NtCurrentTeb(void);
extern unsigned ntdll_umbstowcs(const char *src, unsigned srclen, WCHAR *dst, unsigned dstlen);
extern int ntdll_wcstoumbs(const WCHAR *src, unsigned srclen, char *dst, unsigned dstlen, int strict);
extern NTSTATUS ntdll_get_unix_file_name(const WCHAR *nt, char **unix_name, unsigned disposition);
extern NTSTATUS ntdll_get_dos_file_name(const char *unix_name, WCHAR **dos, unsigned disposition);
extern int __wine_dbg_output(const char *str);
extern const char *__wine_dbg_strdup(const char *str);
extern NTSTATUS KeUserModeCallback(uint32_t id, const void *args, uint32_t len, void **ret, uint32_t *ret_len);   /* ULONG is 32-bit */

struct add_params { int a, b, sum; };
static NTSTATUS add(void *args) { struct add_params *p = args; p->sum = p->a + p->b; return 0; }

struct host_params {
    void *teb;
    NTSTATUS close_status;
    unsigned wide_len;
    WCHAR wide[16];
    int narrow_len, strict_len;
    WCHAR nt_path[260];
    NTSTATUS unix_status;
    char unix_path[512];
    NTSTATUS dos_status;
    WCHAR dos[260];
    NTSTATUS cb_status, cb_plain_status;
    uint32_t cb_len;   /* the same layout on both sides */
    char cb_data[16];
    int dbg_ok;
};
static NTSTATUS host(void *args)
{
    struct host_params *p = args;
    static const WCHAR lone[] = { 'a', 0xD800 };
    char narrow[16];
    p->teb = NtCurrentTeb();
    p->close_status = NtClose((void *)(uintptr_t)0xdead0);
    p->wide_len = ntdll_umbstowcs("h\xC3\xA9llo", 6, p->wide, 16);
    p->narrow_len = ntdll_wcstoumbs(p->wide, p->wide_len, narrow, sizeof narrow, 1);
    p->strict_len = ntdll_wcstoumbs(lone, 2, narrow, sizeof narrow, 1);
    char *u = NULL;
    p->unix_status = ntdll_get_unix_file_name(p->nt_path, &u, 1 /* FILE_OPEN */);
    if (u) { strncpy(p->unix_path, u, sizeof p->unix_path - 1); free(u); }
    WCHAR *d = NULL;
    p->dos_status = ntdll_get_dos_file_name(p->unix_path, &d, 1);
    if (d) { for (int i = 0; i < 259 && d[i]; i++) p->dos[i] = d[i]; free(d); }
    void *ret = NULL; uint32_t len = 0;
    p->cb_status = KeUserModeCallback(0, "ping", 5, &ret, &len);
    p->cb_len = len;
    if (ret && len <= sizeof p->cb_data) memcpy(p->cb_data, ret, len);
    p->cb_plain_status = KeUserModeCallback(1, NULL, 0, &ret, &len);
    p->dbg_ok = __wine_dbg_output("") == 0 && !strcmp(__wine_dbg_strdup("dbg"), "dbg");
    return 0;
}
/* a thread of the library's own: it gets a TEB on its first host call */
struct thread_params { void *teb; NTSTATUS close_status; };
static void *thread_main(void *arg)
{
    struct thread_params *p = arg;
    p->teb = NtCurrentTeb();
    p->close_status = NtClose((void *)(uintptr_t)0xdead0);
    return NULL;
}
static NTSTATUS thread_call(void *args)
{
    pthread_t t;
    if (pthread_create(&t, NULL, thread_main, args)) return 1;
    pthread_join(t, NULL);
    return 0;
}
typedef NTSTATUS (*unixlib_entry_t)(void *);
const unixlib_entry_t __wine_unix_call_funcs[] = { add, host, thread_call };
