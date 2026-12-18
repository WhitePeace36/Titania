/*
 * Wave 1142: Live ASan (SAN=asan) bug-hunt regression tests.
 *
 * Pins every bug found and fixed in Pass #1a:
 * 1. src/wldap32.cpp (tt_ldap_msgfree): heap-use-after-free when calling
 *    ldap_msgfree() twice on a freed LDAPMessage* (read res->lm_msgtype
 *    before track_take ownership check).
 * 2. src/registry.cpp (prune_volatile + sibling drop_closed): heap-use-after-free
 *    deleting a child Key* before TrackedMap::erase(it) called keep(it->second).
 * 3. src/kernel32.cpp (lstr_scan): ASan-clean length/copy/cat across short exact
 *    heap allocations and page-boundary strings (no SSE2 over-read under ASan).
 * 4. src/seh.cpp (tt_seh_frames_left) + src/seh_host_unwind.cpp (restore_xmm):
 *    repeated SEH/VEH host-fault unwinds and longjmp recovery without stale
 *    ASan stack shadow poison or DWARF XMM spill redzone trips.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

/* ---- 1. wldap32: ldap_msgfree double-free UAF (src/wldap32.cpp:3987) ---- */

typedef uintptr_t sock_t;
#define INV_SOCK ((sock_t)(~(sock_t)0))

#pragma pack(push, 1)
typedef struct {
    uint16_t sin_family;
    uint16_t sin_port;
    uint32_t sin_addr;
    char     sin_zero[8];
} sin4_t;
#pragma pack(pop)

typedef struct {
    int (WINAPI *pWSAStartup)(WORD, void *);
    int (WINAPI *pWSACleanup)(void);
    sock_t (WINAPI *psocket)(int, int, int);
    int (WINAPI *pbind)(sock_t, const void *, int);
    int (WINAPI *plisten)(sock_t, int);
    sock_t (WINAPI *paccept)(sock_t, void *, int *);
    int (WINAPI *pgetsockname)(sock_t, void *, int *);
    int (WINAPI *precv)(sock_t, char *, int, int);
    int (WINAPI *psend)(sock_t, const char *, int, int);
    int (WINAPI *pclosesocket)(sock_t);
    sock_t lsock;
    uint16_t port;
} ldap_mock_t;

static uint16_t bswap16(uint16_t v) { return (uint16_t)((v >> 8) | (v << 8)); }
static uint32_t bswap32(uint32_t v)
{
    return ((v & 0xFFu) << 24) | ((v & 0xFF00u) << 8) |
           ((v & 0xFF0000u) >> 8) | ((v & 0xFF000000u) >> 24);
}

static DWORD WINAPI mock_ldap_server(void *arg)
{
    ldap_mock_t *m = (ldap_mock_t *)arg;
    sock_t c = m->paccept(m->lsock, NULL, NULL);
    if (c == INV_SOCK) return 1;
    unsigned char buf[512];
    for (int round = 0; round < 3; round++) {
        int n = m->precv(c, (char *)buf, (int)sizeof(buf), 0);
        if (n <= 4) break;
        /* Minimal BER decode: SEQUENCE { INTEGER msgid, [tag] ... } */
        int p = 2;
        if (buf[1] & 0x80) p += (buf[1] & 0x7F);
        if (p + 2 >= n || buf[p] != 0x02) break;
        int idlen = buf[p + 1];
        if (p + 2 + idlen >= n || idlen < 1 || idlen > 4) break;
        unsigned char idbyte = buf[p + 2 + idlen - 1];
        unsigned char op = buf[p + 2 + idlen];
        if (op == 0x60) {
            /* BindRequest -> BindResponse (0x61) resultCode=0 */
            unsigned char resp[] = {
                0x30, 0x0C, 0x02, 0x01, idbyte,
                0x61, 0x07, 0x0A, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00
            };
            m->psend(c, (const char *)resp, (int)sizeof(resp), 0);
        } else if (op == 0x63) {
            /* SearchRequest -> SearchResultDone (0x65) resultCode=0 */
            unsigned char resp[] = {
                0x30, 0x0C, 0x02, 0x01, idbyte,
                0x65, 0x07, 0x0A, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00
            };
            m->psend(c, (const char *)resp, (int)sizeof(resp), 0);
        } else {
            break;
        }
    }
    m->pclosesocket(c);
    return 0;
}

static void test_wldap32_msgfree_uaf(void)
{
    HMODULE hws = LoadLibraryA("ws2_32.dll");
    HMODULE hld = LoadLibraryA("wldap32.dll");
    CHECK(hws != NULL && hld != NULL, "load ws2_32/wldap32");
    if (!hws || !hld) return;

    ldap_mock_t m;
    memset(&m, 0, sizeof(m));
    m.pWSAStartup = (void *)GetProcAddress(hws, "WSAStartup");
    m.pWSACleanup = (void *)GetProcAddress(hws, "WSACleanup");
    m.psocket = (void *)GetProcAddress(hws, "socket");
    m.pbind = (void *)GetProcAddress(hws, "bind");
    m.plisten = (void *)GetProcAddress(hws, "listen");
    m.paccept = (void *)GetProcAddress(hws, "accept");
    m.pgetsockname = (void *)GetProcAddress(hws, "getsockname");
    m.precv = (void *)GetProcAddress(hws, "recv");
    m.psend = (void *)GetProcAddress(hws, "send");
    m.pclosesocket = (void *)GetProcAddress(hws, "closesocket");

    void *(__cdecl *p_ldap_initA)(char *, ULONG) = (void *)GetProcAddress(hld, "ldap_initA");
    ULONG (__cdecl *p_ldap_search_sA)(void *, char *, ULONG, char *, char **, ULONG, void **) =
        (void *)GetProcAddress(hld, "ldap_search_sA");
    ULONG (__cdecl *p_ldap_msgfree)(void *) = (void *)GetProcAddress(hld, "ldap_msgfree");
    ULONG (__cdecl *p_ldap_unbind_s)(void *) = (void *)GetProcAddress(hld, "ldap_unbind_s");
    CHECK(m.pWSAStartup && p_ldap_initA && p_ldap_search_sA && p_ldap_msgfree && p_ldap_unbind_s,
          "resolve ws2_32/wldap32 exports");
    if (!m.pWSAStartup || !p_ldap_initA || !p_ldap_search_sA || !p_ldap_msgfree || !p_ldap_unbind_s)
        return;

    /* NULL and untracked/bogus pointers must safely return LDAP_SUCCESS (0) */
    CHECK(p_ldap_msgfree(NULL) == 0, "ldap_msgfree(NULL)");
    CHECK(p_ldap_msgfree((void *)(uintptr_t)0xdeadbeefu) == 0, "ldap_msgfree(bogus)");

    unsigned char wsadata[512];
    CHECK(m.pWSAStartup(0x0202, wsadata) == 0, "WSAStartup");
    m.lsock = m.psocket(2 /* AF_INET */, 1 /* SOCK_STREAM */, 6 /* IPPROTO_TCP */);
    CHECK(m.lsock != INV_SOCK, "socket");
    if (m.lsock == INV_SOCK) { m.pWSACleanup(); return; }

    sin4_t sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = 2;
    sa.sin_addr = bswap32(0x7F000001u);
    int salen = (int)sizeof(sa);
    CHECK(m.pbind(m.lsock, &sa, salen) == 0, "bind");
    CHECK(m.pgetsockname(m.lsock, &sa, &salen) == 0, "getsockname");
    m.port = bswap16(sa.sin_port);
    CHECK(m.plisten(m.lsock, 2) == 0, "listen");

    HANDLE th = CreateThread(NULL, 0, mock_ldap_server, &m, 0, NULL);
    CHECK(th != NULL, "CreateThread mock_ldap_server");

    void *ld = p_ldap_initA("127.0.0.1", m.port);
    CHECK(ld != NULL, "ldap_initA");
    if (ld) {
        void *res = NULL;
        ULONG rc = p_ldap_search_sA(ld, "dc=test", 2 /* SUBTREE */, "(cn=test)", NULL, 0, &res);
        CHECK(rc == 0 && res != NULL, "ldap_search_sA rc=%lu res=%p", (unsigned long)rc, res);
        if (res) {
            /* First free returns message type (0x65 = LDAP_RES_SEARCH_RESULT);
             * second free must NOT UAF res->lm_msgtype and must return 0. */
            ULONG t1 = p_ldap_msgfree(res);
            ULONG t2 = p_ldap_msgfree(res);
            ULONG t3 = p_ldap_msgfree(res);
            CHECK(t1 == 0x65, "first ldap_msgfree returned 0x%lx expected 0x65", (unsigned long)t1);
            CHECK(t2 == 0, "second ldap_msgfree returned 0x%lx expected 0", (unsigned long)t2);
            CHECK(t3 == 0, "third ldap_msgfree returned 0x%lx expected 0", (unsigned long)t3);
        }
        CHECK(p_ldap_unbind_s(ld) == 0, "ldap_unbind_s");
    }
    if (th) {
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
    }
    m.pclosesocket(m.lsock);
    m.pWSACleanup();
}

/* ---- 2. registry: prune_volatile & drop_closed UAF (src/registry.cpp:834,2756) ---- */

static int run_child_arg(const char *arg)
{
    char exe[MAX_PATH], cmd[MAX_PATH + 64];
    if (!GetModuleFileNameA(NULL, exe, sizeof(exe))) return -1;
    snprintf(cmd, sizeof(cmd), "\"%s\" %s", exe, arg);
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    memset(&pi, 0, sizeof(pi));
    si.cb = sizeof(si);
    if (!CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) return -1;
    WaitForSingleObject(pi.hProcess, 15000);
    DWORD code = 99;
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return (int)code;
}

static void test_registry_uaf(void)
{
    /* 2a. Sibling bug in drop_closed (src/registry.cpp:2756):
     * RegCopyTreeW(HKEY_LOCAL_MACHINE, NULL, dst) clones HKLM and calls
     * drop_closed(copy), which strips SECURITY and SAM via children.erase(). */
    static const WCHAR dst_path[] = L"Software\\Wave1142AsanDropClosed";
    RegDeleteTreeW(HKEY_CURRENT_USER, dst_path);
    RegDeleteKeyW(HKEY_CURRENT_USER, dst_path);
    HKEY dst = NULL;
    LONG r = RegCreateKeyExW(HKEY_CURRENT_USER, dst_path, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &dst, NULL);
    CHECK(r == ERROR_SUCCESS && dst != NULL, "create drop_closed dst rc=%ld", (long)r);
    if (dst) {
        r = RegCopyTreeW(HKEY_LOCAL_MACHINE, NULL, dst);
        CHECK(r == ERROR_SUCCESS, "RegCopyTreeW(HKLM, NULL, dst) rc=%ld", (long)r);
        /* Verify SECURITY and SAM were stripped cleanly */
        HKEY sec = NULL;
        CHECK(RegOpenKeyExW(dst, L"SECURITY", 0, KEY_READ, &sec) != ERROR_SUCCESS,
              "SECURITY should be stripped by drop_closed");
        if (sec) RegCloseKey(sec);
        RegCloseKey(dst);
    }
    RegDeleteTreeW(HKEY_CURRENT_USER, dst_path);
    RegDeleteKeyW(HKEY_CURRENT_USER, dst_path);

    /* 2b. Live ASan bug in prune_volatile (src/registry.cpp:834):
     * Create a REG_OPTION_VOLATILE key in HKLM, rewrite system.reg.log's boot_id
     * to simulate a reboot, and spawn a child process that triggers load_hive ->
     * prune_volatile(). Under ASan prior to the fix, the child crashed with
     * heap-use-after-free in TrackedMap::keep() at src/registry.cpp:145. */
    static const WCHAR vol_parent[] = L"Software\\Wave1142AsanVolParent";
    RegDeleteTreeW(HKEY_LOCAL_MACHINE, vol_parent);
    RegDeleteKeyW(HKEY_LOCAL_MACHINE, vol_parent);
    HKEY kp = NULL, kv = NULL, kc = NULL;
    r = RegCreateKeyExW(HKEY_LOCAL_MACHINE, vol_parent, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &kp, NULL);
    CHECK(r == ERROR_SUCCESS && kp != NULL, "create vol parent rc=%ld", (long)r);
    if (kp) {
        r = RegCreateKeyExW(kp, L"VolKey", 0, NULL, REG_OPTION_VOLATILE, KEY_ALL_ACCESS, NULL, &kv, NULL);
        CHECK(r == ERROR_SUCCESS && kv != NULL, "create volatile key rc=%ld", (long)r);
        if (kv) {
            r = RegCreateKeyExW(kv, L"NestedVol", 0, NULL, REG_OPTION_VOLATILE, KEY_ALL_ACCESS, NULL, &kc, NULL);
            CHECK(r == ERROR_SUCCESS && kc != NULL, "create nested volatile key rc=%ld", (long)r);
            if (kc) RegCloseKey(kc);
            RegCloseKey(kv);
        }
        /* Only attempt boot_id rewrite when running under Titania with TITANIA_PREFIX */
        char pfx[MAX_PATH] = "";
        if (GetEnvironmentVariableA("TITANIA_PREFIX", pfx, sizeof(pfx)) > 0 && pfx[0] == '/') {
            char log_path[MAX_PATH + 32];
            snprintf(log_path, sizeof(log_path), "Z:%s/system.reg.log", pfx);
            for (char *q = log_path; *q; q++) if (*q == '/') *q = '\\';
            HANDLE f = CreateFileA(log_path, GENERIC_READ | GENERIC_WRITE,
                                   FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                   NULL, OPEN_EXISTING, 0, NULL);
            if (f != INVALID_HANDLE_VALUE) {
                char head[128] = "";
                DWORD got = 0;
                if (ReadFile(f, head, sizeof(head) - 1, &got, NULL) &&
                    !strncmp(head, "TITANIA REGLOG 1 ", 17)) {
                    char *boot = strchr(head + 17, ' ');
                    if (boot) {
                        boot++;
                        for (char *b = boot; *b && *b != '\n'; b++)
                            if (*b != '-') *b = '0';
                        SetFilePointer(f, 0, NULL, FILE_BEGIN);
                        DWORD put = 0;
                        WriteFile(f, head, got, &put, NULL);
                    }
                }
                CloseHandle(f);
                CHECK(run_child_arg("child-check-vol-gone") == 0,
                      "child after reboot must prune volatile key without UAF");
            }
        }
        RegCloseKey(kp);
    }
    RegDeleteTreeW(HKEY_LOCAL_MACHINE, vol_parent);
    RegDeleteKeyW(HKEY_LOCAL_MACHINE, vol_parent);
}

/* ---- 3. kernel32: lstr_scan exact-size heap & guard-page checks ---- */

static void test_lstr_exact_heap_and_guard(void)
{
    static const size_t lens[] = { 0, 1, 2, 3, 7, 8, 9, 15, 16, 17, 31, 32, 33, 63, 64, 65 };
    HANDLE hp = GetProcessHeap();
    for (size_t i = 0; i < sizeof(lens) / sizeof(lens[0]); i++) {
        size_t n = lens[i];
        char *sa = (char *)HeapAlloc(hp, 0, n + 1);
        char *da = (char *)HeapAlloc(hp, 0, n + 8);
        WCHAR *sw = (WCHAR *)HeapAlloc(hp, 0, (n + 1) * sizeof(WCHAR));
        WCHAR *dw = (WCHAR *)HeapAlloc(hp, 0, (n + 8) * sizeof(WCHAR));
        CHECK(sa && da && sw && dw, "HeapAlloc len=%zu", n);
        if (sa && da && sw && dw) {
            for (size_t j = 0; j < n; j++) {
                sa[j] = (char)('a' + (j % 26));
                sw[j] = (WCHAR)(L'A' + (j % 26));
            }
            sa[n] = '\0';
            sw[n] = 0;
            CHECK(lstrlenA(sa) == (int)n, "lstrlenA len=%zu", n);
            CHECK(lstrlenW(sw) == (int)n, "lstrlenW len=%zu", n);
            CHECK(lstrcpyA(da, sa) == da && strcmp(da, sa) == 0, "lstrcpyA len=%zu", n);
            CHECK(lstrcpyW(dw, sw) == dw && memcmp(dw, sw, (n + 1) * sizeof(WCHAR)) == 0, "lstrcpyW len=%zu", n);
            da[0] = '\0';
            dw[0] = 0;
            CHECK(lstrcatA(da, sa) == da && strcmp(da, sa) == 0, "lstrcatA len=%zu", n);
            CHECK(lstrcatW(dw, sw) == dw && memcmp(dw, sw, (n + 1) * sizeof(WCHAR)) == 0, "lstrcatW len=%zu", n);
            CHECK(lstrcpynA(da, sa, (int)(n + 1)) == da && strcmp(da, sa) == 0, "lstrcpynA len=%zu", n);
            CHECK(lstrcpynW(dw, sw, (int)(n + 1)) == dw && memcmp(dw, sw, (n + 1) * sizeof(WCHAR)) == 0, "lstrcpynW len=%zu", n);
        }
        if (sa) HeapFree(hp, 0, sa);
        if (da) HeapFree(hp, 0, da);
        if (sw) HeapFree(hp, 0, sw);
        if (dw) HeapFree(hp, 0, dw);
    }

    /* Page-boundary string ending at the very last byte/WCHAR before PAGE_NOACCESS */
    char *pages = (char *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(pages != NULL, "VirtualAlloc 2 pages");
    if (pages) {
        DWORD oldp = 0;
        CHECK(VirtualProtect(pages + 4096, 4096, PAGE_NOACCESS, &oldp), "VirtualProtect PAGE_NOACCESS");
        char *end_a = pages + 4096 - 10;
        memcpy(end_a, "123456789", 10);
        CHECK(lstrlenA(end_a) == 9, "lstrlenA at page boundary");
        WCHAR *end_w = (WCHAR *)(pages + 4096 - 10 * sizeof(WCHAR));
        for (int k = 0; k < 9; k++) end_w[k] = (WCHAR)(L'0' + k);
        end_w[9] = 0;
        CHECK(lstrlenW(end_w) == 9, "lstrlenW at page boundary");
        VirtualFree(pages, 0, MEM_RELEASE);
    }
}

/* ---- 4. SEH stack unpoisoning + DWARF XMM unwind under repeated faults ---- */

static jmp_buf g_seh_jb;
static volatile LONG g_veh_hits;

static LONG CALLBACK wave1142_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION) {
        InterlockedIncrement(&g_veh_hits);
        longjmp(g_seh_jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void test_seh_repeated_unwinds(void)
{
    void *bad = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
    CHECK(bad != NULL, "VirtualAlloc PAGE_NOACCESS");
    if (!bad) return;

    void *h = AddVectoredExceptionHandler(1, wave1142_veh);
    CHECK(h != NULL, "AddVectoredExceptionHandler");
    if (!h) { VirtualFree(bad, 0, MEM_RELEASE); return; }

    for (int round = 0; round < 8; round++) {
        volatile int caught = 0;
        if (setjmp(g_seh_jb) == 0) {
            /* Fault through a host API (GetExitCodeThread with PAGE_NOACCESS out-ptr)
             * to exercise both DWARF XMM unwind (seh_host_unwind.cpp) and ASan stack
             * shadow unpoisoning across repeated non-local jumps (seh.cpp). */
            GetExitCodeThread(GetCurrentThread(), (LPDWORD)bad);
        } else {
            caught = 1;
        }
        CHECK(caught == 1, "VEH caught GetExitCodeThread AV round %d", round);
    }
    CHECK(g_veh_hits == 8, "expected 8 VEH hits, got %ld", (long)g_veh_hits);
    RemoveVectoredExceptionHandler(h);
    VirtualFree(bad, 0, MEM_RELEASE);
}

int main(int argc, char **argv)
{
    if (argc >= 2 && strcmp(argv[1], "child-check-vol-gone") == 0) {
        HKEY k = NULL;
        LONG r = RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"Software\\Wave1142AsanVolParent\\VolKey",
                               0, KEY_READ, &k);
        if (k) RegCloseKey(k);
        return (r == ERROR_FILE_NOT_FOUND) ? 0 : 1;
    }

    test_wldap32_msgfree_uaf();
    test_registry_uaf();
    test_lstr_exact_heap_and_guard();
    test_seh_repeated_unwinds();

    if (g_fails == 0) {
        printf("WAVE_1142 OK\n");
        return 0;
    }
    printf("WAVE_1142 FAIL (%d)\n", g_fails);
    return 1;
}
