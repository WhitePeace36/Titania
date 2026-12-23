/* Lists read while another process changes them (scan-lists-by-index, LI-2 and LI-4): the tables of IP Helper and the
 * module lists of another process. What stays open or loaded all the time must be in every list exactly once.
 *   tables: UDP and TCP tables while another process opens and closes sockets (own ports; one port shared by all; more
 *           rows than one kernel message holds), the owner of a helper's socket opened right after a table was read
 *   values: a registry value that grows between "how large?" and "give it to me"
 *   processes: dbgeng's list on a machine with more than 256 of them (tests/live_lists.sh makes them)
 *   modules: Toolhelp, psapi and dbghelp on a process whose module list changes, is broken or was relinked by the program
 *   routes: routes and neighbours while ip(8) changes them (tests/live_lists.sh makes the network namespace) */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <netioapi.h>
#include <tlhelp32.h>
#include <psapi.h>
#include <dbghelp.h>
#include <winternl.h>
#include <shlwapi.h>
#include <initguid.h>
#include <dbgeng.h>
#include <stdio.h>
#include <stdlib.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL %d: %s (error %lu)\n", __LINE__, #c, GetLastError()); fails++; } } while (0)

/* ------------------------------------------------------------------ the other process */
static HANDLE ev(const char *what) { char n[64]; const char *id = getenv("TT_LL_ID"); snprintf(n, sizeof n, "tt_ll_%s_%s", what, id ? id : "0"); return CreateEventA(NULL, FALSE, FALSE, n); }
static HANDLE ready, go, stop;
static PROCESS_INFORMATION child(const char *what)
{
    char exe[MAX_PATH], cmd[MAX_PATH + 64];
    GetModuleFileNameA(NULL, exe, MAX_PATH);
    snprintf(cmd, sizeof cmd, "\"%s\" %s", exe, what);
    STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi = { 0 };
    CHECK(CreateProcessA(exe, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi));
    CHECK(WaitForSingleObject(ready, 20000) == WAIT_OBJECT_0);
    return pi;
}
static void end(PROCESS_INFORMATION *pi)
{
    SetEvent(stop); SetEvent(go);
    CHECK(WaitForSingleObject(pi->hProcess, 20000) == WAIT_OBJECT_0);
    DWORD code = 99; GetExitCodeProcess(pi->hProcess, &code);
    CHECK(code == 0);
    CloseHandle(pi->hProcess); CloseHandle(pi->hThread);
    ResetEvent(go); ResetEvent(stop);
}

/* ------------------------------------------------------------------ sockets */
static SOCKET sock(int tcp, int port, u_short *got)
{
    SOCKET s = socket(AF_INET, tcp ? SOCK_STREAM : SOCK_DGRAM, 0);
    struct sockaddr_in a = { 0 }; int al = sizeof a; BOOL one = TRUE;
    a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK); a.sin_port = htons((u_short)port);
    if (port) setsockopt(s, SOL_SOCKET, SO_REUSEADDR, (char *)&one, sizeof one);
    if (s == INVALID_SOCKET || bind(s, (struct sockaddr *)&a, sizeof a) || (tcp && listen(s, 1)) || getsockname(s, (struct sockaddr *)&a, &al)) { if (s != INVALID_SOCKET) closesocket(s); return INVALID_SOCKET; }
    if (got) *got = a.sin_port;
    return s;
}
static int socket_storm(int tcp, int port)
{
    SOCKET s[8];
    for (int i = 0; i < 8; i++) s[i] = sock(tcp, port, NULL);
    SetEvent(ready);
    WaitForSingleObject(go, 20000);   /* (these are older than the parent's: in front of them or behind them in a bucket) */
    while (WaitForSingleObject(stop, 0) == WAIT_TIMEOUT) {
        for (int i = 0; i < 8; i++) closesocket(s[i]);
        for (int i = 0; i < 8; i++) s[i] = sock(tcp, port, NULL);
    }
    return 0;
}
static BYTE buf[1 << 20];
/* rows of this process per port, counted in n[port] */
static DWORD table(int tcp, unsigned short *n)
{
    DWORD size = sizeof buf, me = GetCurrentProcessId();
    memset(n, 0, 65536 * sizeof *n);
    DWORD e = tcp ? GetExtendedTcpTable(buf, &size, FALSE, AF_INET, TCP_TABLE_OWNER_PID_LISTENER, 0) : GetExtendedUdpTable(buf, &size, FALSE, AF_INET, UDP_TABLE_OWNER_PID, 0);
    if (e) return e;
    if (tcp) { MIB_TCPTABLE_OWNER_PID *t = (void *)buf; for (DWORD i = 0; i < t->dwNumEntries; i++) if (t->table[i].dwOwningPid == me) n[t->table[i].dwLocalPort & 0xFFFF]++; }
    else { MIB_UDPTABLE_OWNER_PID *t = (void *)buf; for (DWORD i = 0; i < t->dwNumEntries; i++) if (t->table[i].dwOwningPid == me) n[t->table[i].dwLocalPort & 0xFFFF]++; }
    return 0;
}
static void sockets(const char *name, int tcp, int count, int port, DWORD ms)
{
    static SOCKET s[512]; static u_short p[512]; static unsigned short want[65536], got[65536];
    char cmd[64]; snprintf(cmd, sizeof cmd, "storm %d %d", tcp, port);
    PROCESS_INFORMATION pi = child(cmd);
    memset(want, 0, sizeof want);
    for (int i = 0; i < count; i++) { s[i] = sock(tcp, port, &p[i]); CHECK(s[i] != INVALID_SOCKET); want[p[i]]++; }
    CHECK(table(tcp, got) == 0 && !memcmp(got, want, sizeof got));   /* nothing moves yet */
    SetEvent(go);
    int calls = 0, wrong = 0, missing = 0, extra = 0;
    for (DWORD t0 = GetTickCount(); GetTickCount() - t0 < ms || calls < 20; calls++) {
        CHECK(table(tcp, got) == 0);
        int bad = 0;
        for (int i = 0; i < 65536; i++) if (got[i] != want[i]) { bad = 1; if (got[i] < want[i]) missing += want[i] - got[i]; else extra += got[i] - want[i]; }
        wrong += bad;
    }
    printf("%s: %d of %d tables wrong (%d rows missing, %d too many)\n", name, wrong, calls, missing, extra);
    CHECK(wrong == 0);
    end(&pi);
    for (int i = 0; i < count; i++) closesocket(s[i]);
}
/* a helper opens its listener right after a table was read (the owners are kept for a second) */
static int helper(void)
{
    HANDLE m = OpenFileMappingA(FILE_MAP_WRITE, FALSE, "tt_ll_port");
    volatile LONG *port = m ? MapViewOfFile(m, FILE_MAP_WRITE, 0, 0, 4) : NULL;
    if (!port) return 1;
    SetEvent(ready);
    for (;;) {
        WaitForSingleObject(go, 20000);
        if (WaitForSingleObject(stop, 0) == WAIT_OBJECT_0) return 0;
        u_short p = 0; SOCKET s = sock(1, 0, &p);
        if (s == INVALID_SOCKET) return 2;
        *port = p;
        SetEvent(ready);
        WaitForSingleObject(go, 20000);
        closesocket(s);
        SetEvent(ready);
    }
}
static void owners(void)
{
    HANDLE m = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4, "tt_ll_port");
    volatile LONG *port = MapViewOfFile(m, FILE_MAP_WRITE, 0, 0, 4);
    PROCESS_INFORMATION pi = child("helper");
    int wrong = 0;
    for (int i = 0; i < 20; i++) {
        DWORD size = sizeof buf, owner = 0;
        SOCKET mine = sock(1, 0, NULL);
        GetExtendedTcpTable(buf, &size, FALSE, AF_INET, TCP_TABLE_OWNER_PID_LISTENER, 0);   /* the owners are read here */
        SetEvent(go); CHECK(WaitForSingleObject(ready, 20000) == WAIT_OBJECT_0);
        size = sizeof buf;
        CHECK(GetExtendedTcpTable(buf, &size, FALSE, AF_INET, TCP_TABLE_OWNER_PID_LISTENER, 0) == 0);
        MIB_TCPTABLE_OWNER_PID *t = (void *)buf;
        for (DWORD k = 0; k < t->dwNumEntries; k++) if ((LONG)(t->table[k].dwLocalPort & 0xFFFF) == *port) owner = t->table[k].dwOwningPid;
        wrong += owner != pi.dwProcessId;
        SetEvent(go); CHECK(WaitForSingleObject(ready, 20000) == WAIT_OBJECT_0);
        closesocket(mine);
    }
    printf("owner of a helper's new listener: %d of 20 wrong\n", wrong);
    CHECK(wrong == 0);
    end(&pi);
    UnmapViewOfFile((void *)port); CloseHandle(m);
}
/* the other readers of the same tables */
static void tables_agree(void)
{
    SOCKET u[3], l = sock(1, 0, NULL), c = socket(AF_INET, SOCK_STREAM, 0); struct sockaddr_in a = { 0 }; int al = sizeof a;
    for (int i = 0; i < 3; i++) u[i] = sock(0, 0, NULL);
    getsockname(l, (struct sockaddr *)&a, &al);
    CHECK(!connect(c, (struct sockaddr *)&a, sizeof a));
    DWORD size = sizeof buf, all, lis, con, me = GetCurrentProcessId(), mine[3] = { 0 };
    MIB_TCPTABLE_OWNER_PID *t = (void *)buf;
    static const int cls[3] = { TCP_TABLE_OWNER_PID_ALL, TCP_TABLE_OWNER_PID_LISTENER, TCP_TABLE_OWNER_PID_CONNECTIONS };
    for (int k = 0; k < 3; k++) {
        size = sizeof buf;
        CHECK(GetExtendedTcpTable(t, &size, TRUE, AF_INET, cls[k], 0) == 0);
        for (DWORD i = 0; i < t->dwNumEntries; i++) {
            if (t->table[i].dwLocalPort == a.sin_port && t->table[i].dwOwningPid == me) mine[k]++;
            if (k) CHECK((t->table[i].dwState == MIB_TCP_STATE_LISTEN) == (k == 1));
        }
        if (k == 0) all = t->dwNumEntries; else if (k == 1) lis = t->dwNumEntries; else con = t->dwNumEntries;
    }
    CHECK(all == lis + con);
    CHECK(mine[0] == 1 && mine[1] == 1 && mine[2] == 0);   /* (the connection's other end has no owner before accept) */
    MIB_TCPSTATS ts; MIB_UDPSTATS us; MIB_UDPTABLE *ut = (void *)buf;
    CHECK(GetTcpStatisticsEx(&ts, AF_INET) == 0 && ts.dwNumConns == all && ts.dwCurrEstab == 2);
    size = sizeof buf; CHECK(GetUdpTable(ut, &size, TRUE) == 0);
    CHECK(GetUdpStatisticsEx(&us, AF_INET) == 0 && us.dwNumAddrs == ut->dwNumEntries && ut->dwNumEntries >= 3);
    for (int i = 0; i < 3; i++) closesocket(u[i]);
    closesocket(c); closesocket(l);
}

/* ------------------------------------------------------------------ modules */
typedef struct { LIST_ENTRY load, mem, init; void *base, *entry; ULONG size; UNICODE_STRING full, name; } LDR;
static LIST_ENTRY *ldr_head(void)
{
#ifdef _WIN64
    BYTE *peb = (BYTE *)__readgsqword(0x60); return (LIST_ENTRY *)(*(BYTE **)(peb + 0x18) + 0x10);
#else
    BYTE *peb = (BYTE *)__readfsdword(0x30); return (LIST_ENTRY *)(*(BYTE **)(peb + 0x0C) + 0x0C);
#endif
}
static void cut(LIST_ENTRY *e) { e->Blink->Flink = e->Flink; e->Flink->Blink = e->Blink; }
static void after(LIST_ENTRY *at, LIST_ENTRY *e) { e->Flink = at->Flink; e->Blink = at; at->Flink->Blink = e; at->Flink = e; }
static const char *const dlls[] = { "version.dll", "winmm.dll", "wininet.dll", "winhttp.dll", "cabinet.dll", "msi.dll", "setupapi.dll", "wtsapi32.dll",
                                    "userenv.dll", "netapi32.dll", "secur32.dll", "crypt32.dll", "wintrust.dll", "dnsapi.dll", "mpr.dll", "powrprof.dll" };
/* The list as it changes when DLLs are unloaded and others get their memory: eight entries from the middle go to the end
 * (and later back); all others stay where they are. Beside it a DLL is really loaded and freed. */
static int module_storm(void)
{
    LIST_ENTRY *head = ldr_head(), *e = head->Flink, *moved[8], *at;
    for (int i = 0; i < 16; i++) LoadLibraryA(dlls[i]);
    for (int i = 0; i < 4; i++) e = e->Flink;
    for (int i = 0; i < 8; i++, e = e->Flink) moved[i] = e;
    at = moved[0]->Blink;
    SetEvent(ready);
    WaitForSingleObject(go, 20000);
    while (WaitForSingleObject(stop, 1) == WAIT_TIMEOUT) {
        for (int i = 0; i < 8; i++) { cut(moved[i]); after(head->Blink, moved[i]); }
        Sleep(1);
        for (int i = 7; i >= 0; i--) { cut(moved[i]); after(at, moved[i]); }
        HMODULE m = LoadLibraryA("cfgmgr32.dll");
        FreeLibrary(m);
    }
    return 0;
}
static int list_broken(int how)
{
    LIST_ENTRY *e = ldr_head()->Flink;
    for (int i = 0; i < 16; i++) LoadLibraryA(dlls[i]);
    for (int i = 0; i < 8; i++) e = e->Flink;
    LIST_ENTRY was = *e;
    if (how == 1) e->Flink = (LIST_ENTRY *)(ULONG_PTR)0x10;      /* leads nowhere */
    if (how == 2) e->Blink = e->Flink;                           /* the program's own work: forward it is whole */
    SetEvent(ready);
    WaitForSingleObject(stop, 20000);
    *e = was;
    return 0;
}
/* 4000 entries with two names of 64 KB each before the real ones' end: what a hostile program can put there */
static int list_of_names(void)
{
    LIST_ENTRY *head = ldr_head(), *last = head->Blink;
    WCHAR *text = malloc(131072);
    LDR *e = calloc(4000, sizeof *e);
    if (!text || !e) return 1;
    for (int i = 0; i < 65536; i++) text[i] = L'n';
    for (int i = 0; i < 4000; i++) {
        e[i].base = (void *)(ULONG_PTR)(0x10000000 + i * 0x10000); e[i].size = 0x1000;
        e[i].full.Length = e[i].name.Length = 0xFFFE; e[i].full.Buffer = text; e[i].name.Buffer = text + 32768;
        after(head->Blink, &e[i].load);
    }
    SetEvent(ready);
    WaitForSingleObject(stop, 20000);
    head->Blink = last; last->Flink = head;
    return 0;
}
struct mods { DWORD n; void *base[256]; };
static void add(struct mods *m, void *b) { if (m->n < 256) m->base[m->n++] = b; }
static DWORD toolhelp(DWORD pid, struct mods *m)
{
    m->n = 0;
    HANDLE s = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE, pid);
    if (s == INVALID_HANDLE_VALUE) return GetLastError();
    MODULEENTRY32W me = { sizeof me };
    for (BOOL ok = Module32FirstW(s, &me); ok; ok = Module32NextW(s, &me)) if (me.szModule[0] && me.szExePath[0]) add(m, me.modBaseAddr);
    CloseHandle(s);
    return 0;
}
static DWORD psapi(HANDLE p, struct mods *m)
{
    DWORD need = 0;
    m->n = 0;
    if (!EnumProcessModules(p, (HMODULE *)m->base, sizeof m->base, &need)) return GetLastError();
    m->n = need / sizeof(HMODULE);
    return 0;
}
static DWORD minidump(PROCESS_INFORMATION *pi, HANDLE f, struct mods *m)
{
    MINIDUMP_DIRECTORY *d; void *st = NULL; ULONG sz;
    m->n = 0;
    SetFilePointer(f, 0, NULL, FILE_BEGIN);
    if (!MiniDumpWriteDump(pi->hProcess, pi->dwProcessId, f, MiniDumpNormal, NULL, NULL, NULL)) return GetLastError() ? GetLastError() : 1;
    HANDLE map = CreateFileMappingA(f, NULL, PAGE_READONLY, 0, 0, NULL);
    void *v = MapViewOfFile(map, FILE_MAP_READ, 0, 0, 0);
    if (v && MiniDumpReadDumpStream(v, ModuleListStream, &d, &st, &sz) && st) {
        MINIDUMP_MODULE_LIST *l = st;
        for (ULONG32 i = 0; i < l->NumberOfModules; i++) { MINIDUMP_MODULE mm; memcpy(&mm, (BYTE *)l + 4 + i * sizeof mm, sizeof mm); add(m, (void *)(ULONG_PTR)mm.BaseOfImage); }
    }
    UnmapViewOfFile(v); CloseHandle(map);
    return 0;
}
static int times(const struct mods *m, void *b) { int n = 0; for (DWORD i = 0; i < m->n; i++) n += m->base[i] == b; return n; }
static BOOL CALLBACK count_cb(PCSTR name, DWORD64 base, ULONG size, PVOID ctx) { (void)name; (void)base; (void)size; ++*(int *)ctx; return TRUE; }
static void modules(void)
{
    PROCESS_INFORMATION pi = child("quiet");
    static struct mods all, m;
    CHECK(toolhelp(pi.dwProcessId, &all) == 0 && all.n > 16);
    CHECK(psapi(pi.hProcess, &m) == 0 && m.n == all.n && !memcmp(m.base, all.base, all.n * sizeof *all.base));   /* (the order too) */
    end(&pi);

    /* the program changed the links back itself: still the whole list */
    pi = child("relinked");
    CHECK(toolhelp(pi.dwProcessId, &m) == 0 && m.n == all.n);
    CHECK(psapi(pi.hProcess, &m) == 0 && m.n == all.n);
    end(&pi);

    /* A list that leads nowhere and does not change: the nine modules before the break, at once. Bug: ERROR_BAD_LENGTH, and
     * the programs that ask again until it goes away, as Microsoft says, never ended; a look-up of one module failed too. */
    pi = child("broken");
    int seen = 0, tries = 0; DWORD e; WCHAR w[MAX_PATH]; MODULEINFO mi;
    while ((e = toolhelp(pi.dwProcessId, &m)) == ERROR_BAD_LENGTH && ++tries < 100) { }
    CHECK(e == 0 && tries == 0);
    CHECK(m.n == 9 && !memcmp(m.base, all.base, 9 * sizeof *m.base));
    CHECK(psapi(pi.hProcess, &m) == 0 && m.n == 9 && !memcmp(m.base, all.base, 9 * sizeof *m.base));
    CHECK(EnumerateLoadedModules64(pi.hProcess, count_cb, &seen) && seen == 9);
    CHECK(GetModuleBaseNameW(pi.hProcess, NULL, w, MAX_PATH) && !_wcsicmp(w, L"test_live_lists_1440.exe"));
    for (int i = 0; i < 9; i++) {
        CHECK(GetModuleBaseNameW(pi.hProcess, all.base[i], w, MAX_PATH) && w[0]);
        CHECK(GetModuleFileNameExW(pi.hProcess, all.base[i], w, MAX_PATH) && w[0]);
        CHECK(GetModuleInformation(pi.hProcess, all.base[i], &mi, sizeof mi) && mi.lpBaseOfDll == all.base[i] && mi.SizeOfImage);
    }
    SetLastError(0);
    CHECK(!GetModuleBaseNameW(pi.hProcess, all.base[12], w, MAX_PATH) && GetLastError() == ERROR_INVALID_HANDLE);   /* (behind the break) */
    end(&pi);

    /* names without end: a call takes a bounded amount of memory (bug: 546 MB) */
    pi = child("names");
    PROCESS_MEMORY_COUNTERS before, now;
    CHECK(GetProcessMemoryInfo(GetCurrentProcess(), &before, sizeof before));
    CHECK(toolhelp(pi.dwProcessId, &m) == 0 && m.n == 256);
    CHECK(GetModuleBaseNameW(pi.hProcess, NULL, w, MAX_PATH));
    CHECK(GetProcessMemoryInfo(GetCurrentProcess(), &now, sizeof now));
    printf("4000 modules with long names: peak %lu MB more\n", (unsigned long)((now.PeakWorkingSetSize - before.WorkingSetSize) >> 20));
    CHECK(now.PeakWorkingSetSize - before.WorkingSetSize < 64u << 20);
    end(&pi);

    /* while it changes */
    pi = child("modstorm");
    char dir[MAX_PATH], path[MAX_PATH];
    GetTempPathA(sizeof dir, dir); snprintf(path, sizeof path, "%stt_ll_%lu.dmp", dir, GetCurrentProcessId());
    HANDLE f = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE, NULL);
    static const char *const how[3] = { "CreateToolhelp32Snapshot", "EnumProcessModules", "MiniDumpWriteDump" };
    CHECK(f != INVALID_HANDLE_VALUE);
    CHECK(toolhelp(pi.dwProcessId, &all) == 0 && all.n > 16);
    SetEvent(go);
    for (int k = 0; k < 3; k++) {
        int lists = 0, again = 0, wrong = 0;
        for (DWORD t0 = GetTickCount(); GetTickCount() - t0 < 350 || lists < 10; ) {
            DWORD e = k == 0 ? toolhelp(pi.dwProcessId, &m) : k == 1 ? psapi(pi.hProcess, &m) : minidump(&pi, f, &m);
            if (e == (k == 0 ? ERROR_BAD_LENGTH : ERROR_PARTIAL_COPY) && again < 1000) { again++; continue; }   /* (allowed: the caller asks again) */
            CHECK(e == 0);
            int bad = 0;
            for (DWORD i = 0; i < all.n; i++) { int n = times(&m, all.base[i]); bad += i >= 4 && i < 12 ? n > 1 : n != 1; }   /* (4 to 11 move) */
            wrong += bad != 0; lists++;
        }
        printf("%s: %d of %d module lists wrong, %d errors\n", how[k], wrong, lists, again);
        CHECK(wrong == 0);
    }
    CloseHandle(f);
    end(&pi);
}

/* ------------------------------------------------------------------ a registry value asked for its size, then read, while it grows and shrinks */
#define VKEY L"Software\\Microsoft\\Internet Explorer\\Main"
#define VNAME L"Start Page"
static HKEY volatile storm_key;
static const WCHAR small_v[] = L"http://a/"; static WCHAR big_v[1500]; static volatile LONG quit, written;
static DWORD WINAPI value_storm(void *unused)
{
    (void)unused;
    for (int i = 0; !quit; i++) {
        const WCHAR *v = i & 1 ? big_v : small_v;
        RegSetValueExW(storm_key, VNAME, 0, REG_SZ, (const BYTE *)v, (DWORD)(wcslen(v) + 1) * 2); written++;
        for (volatile int k = 0; k < 300; k++) { }
    }
    return 0;
}
static int whole(const WCHAR *w) { return w && (!wcscmp(w, small_v) || !wcscmp(w, big_v)); }
static int whole_a(const char *a) { WCHAR w[2000]; return MultiByteToWideChar(CP_ACP, 0, a, -1, w, 2000) && whole(w); }
static HKEY vkey;
static HMODULE shlwapi, resutils, setupapi, hlink, mfplat;
#define FN(m, name, ret, ...) ((ret (WINAPI *)(__VA_ARGS__))(void *)GetProcAddress(m, name))
static int v_shget(void) { WCHAR b[2000]; DWORD n = sizeof b, t; return !FN(shlwapi, "SHGetValueW", LONG, HKEY, LPCWSTR, LPCWSTR, DWORD *, void *, DWORD *)(HKEY_CURRENT_USER, VKEY, VNAME, &t, b, &n) && whole(b); }
static int v_shget_a(void) { char b[2000]; DWORD n = sizeof b, t; return !FN(shlwapi, "SHGetValueA", LONG, HKEY, LPCSTR, LPCSTR, DWORD *, void *, DWORD *)(HKEY_CURRENT_USER, "Software\\Microsoft\\Internet Explorer\\Main", "Start Page", &t, b, &n) && whole_a(b); }
static int v_us(void) { char b[2000]; DWORD n = sizeof b, t; return !FN(shlwapi, "SHRegGetUSValueA", LONG, LPCSTR, LPCSTR, DWORD *, void *, DWORD *, BOOL, void *, DWORD)("Software\\Microsoft\\Internet Explorer\\Main", "Start Page", &t, b, &n, FALSE, NULL, 0) && whole_a(b); }
static int v_stream(void)
{
    IStream *s = FN(shlwapi, "SHOpenRegStream2W", IStream *, HKEY, LPCWSTR, LPCWSTR, DWORD)(HKEY_CURRENT_USER, VKEY, VNAME, STGM_READ);
    WCHAR b[2000] = { 0 }; ULONG got = 0;
    if (s) { s->lpVtbl->Read(s, b, sizeof b - 2, &got); s->lpVtbl->Release(s); }
    return whole(b);
}
static int v_bin(void) { BYTE *b = NULL; DWORD n; int ok = !FN(resutils, "ResUtilGetBinaryValue", DWORD, HKEY, LPCWSTR, BYTE **, DWORD *)(vkey, VNAME, &b, &n) && whole((WCHAR *)b); LocalFree(b); return ok; }
static int v_sz(void) { WCHAR *b = FN(resutils, "ResUtilGetSzValue", WCHAR *, HKEY, LPCWSTR)(vkey, VNAME); int ok = whole(b); LocalFree(b); return ok; }
static int v_setup(void)
{
    BYTE *b = NULL; DWORD t, n;
    int ok = !FN(setupapi, "QueryRegistryValue", LONG, HKEY, LPCWSTR, BYTE **, DWORD *, DWORD *)(vkey, VNAME, &b, &t, &n) && whole((WCHAR *)b);
    if (b) FN(setupapi, "MyFree", void, void *)(b);
    return ok;
}
static int v_hlink(void) { WCHAR *w = NULL; int ok = !FN(hlink, "HlinkGetSpecialReference", HRESULT, ULONG, WCHAR **)(0 /* HLSR_HOME */, &w) && whole(w); CoTaskMemFree(w); return ok; }
static int v_property(void)   /* CLUSPROP: the name's size and text, then the value's */
{
    struct { WCHAR *Name, *KeyName; DWORD Format; ULONG_PTR Default; DWORD Minimum, Maximum, Flags, Offset; } item = { (WCHAR *)VNAME, NULL, 3 /* CLUSPROP_FORMAT_SZ */, 0, 0, 0, 0, 0 };
    BYTE b[4096]; void *at = b; DWORD n = sizeof b, name, len;
    if (FN(resutils, "ResUtilGetProperty", DWORD, HKEY, const void *, void **, DWORD *)(vkey, &item, &at, &n)) return 0;
    memcpy(&name, b + 4, 4); name = 8 + ((name + 3) & ~3u);
    memcpy(&len, b + name + 4, 4);
    return (len == sizeof small_v || len == sizeof big_v) && whole((WCHAR *)(b + name + 8));
}
static int v_mf(void)   /* the buffer may be too small by then, with the new size; nothing else */
{
    WCHAR b[2000]; DWORD n = 100;
    HRESULT hr = FN(mfplat, "MFGetConfigurationString", HRESULT, LPCWSTR, LPCWSTR, WCHAR *, DWORD *)(L"tt_ll", VNAME, b, &n);
    return hr == 0 ? whole(b) : hr == HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER) && n >= 1500;
}
static void values(void)
{
    static const struct { const char *name; int (*read)(void); } api[] = {
        { "SHGetValueW", v_shget }, { "SHGetValueA", v_shget_a }, { "SHRegGetUSValueA", v_us }, { "SHOpenRegStream2W", v_stream },
        { "ResUtilGetBinaryValue", v_bin }, { "ResUtilGetSzValue", v_sz }, { "setupapi QueryRegistryValue", v_setup }, { "HlinkGetSpecialReference", v_hlink },
        { "ResUtilGetProperty", v_property }, { "MFGetConfigurationString", v_mf } };
    enum { N = sizeof api / sizeof *api }; HKEY mfkey;
    shlwapi = LoadLibraryA("shlwapi.dll"); resutils = LoadLibraryA("resutils.dll"); setupapi = LoadLibraryA("setupapi.dll"); hlink = LoadLibraryA("hlink.dll"); mfplat = LoadLibraryA("mfplat.dll");
    DWORD disp;
    for (int i = 0; i < 1499; i++) big_v[i] = L'b';
    CHECK(!RegCreateKeyExW(HKEY_CURRENT_USER, VKEY, 0, NULL, REG_OPTION_VOLATILE, KEY_ALL_ACCESS, NULL, &vkey, &disp));
    CHECK(!RegSetValueExW(vkey, VNAME, 0, REG_SZ, (const BYTE *)small_v, sizeof small_v));
    CHECK(!RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows Media Foundation\\tt_ll", 0, NULL, REG_OPTION_VOLATILE, KEY_ALL_ACCESS, NULL, &mfkey, &disp));
    CHECK(!RegSetValueExW(mfkey, VNAME, 0, REG_SZ, (const BYTE *)small_v, sizeof small_v));
    for (int k = 0; k < N; k++) CHECK(api[k].read());
    storm_key = vkey;
    HANDLE t = CreateThread(NULL, 0, value_storm, NULL, 0, NULL);
    for (int k = 0; k < N; k++) {
        storm_key = api[k].read == v_mf ? mfkey : vkey;
        int calls = 0, wrong = 0;
        for (DWORD t0 = GetTickCount(); GetTickCount() - t0 < 150; calls++) wrong += !api[k].read();
        printf("%s: %d of %d values wrong (%ld written)\n", api[k].name, wrong, calls, written);
        CHECK(wrong == 0);
    }
    quit = 1; WaitForSingleObject(t, INFINITE); CloseHandle(t); RegCloseKey(vkey); RegCloseKey(mfkey);
}

/* ------------------------------------------------------------------ routes and neighbours (tests/live_lists.sh) */
static void routes(int want)
{
    static const char *const how[4] = { "GetIpForwardTable2 (IPv4)", "GetIpForwardTable2 (IPv6)", "GetIpNetTable2 (IPv4)", "GetIpNetTable" };
    for (int k = 0; k < 4; k++) {
        int calls = 0, wrong = 0;
        for (DWORD t0 = GetTickCount(); GetTickCount() - t0 < 500; calls++) {
            int n = 0;
            if (k < 2) {
                MIB_IPFORWARD_TABLE2 *t = NULL;
                CHECK(GetIpForwardTable2(k ? AF_INET6 : AF_INET, &t) == 0);
                for (ULONG i = 0; t && i < t->NumEntries; i++) {
                    SOCKADDR_INET *a = &t->Table[i].DestinationPrefix.Prefix;
                    n += k ? a->Ipv6.sin6_addr.s6_addr[0] == 0xFD && a->Ipv6.sin6_addr.s6_addr[1] == 1 : (ntohl(a->Ipv4.sin_addr.s_addr) >> 16) == 0x0A01;   /* fd01::/16, 10.1/16 */
                }
                FreeMibTable(t);
            } else if (k == 2) {
                MIB_IPNET_TABLE2 *t = NULL;
                CHECK(GetIpNetTable2(AF_INET, &t) == 0);
                for (ULONG i = 0; t && i < t->NumEntries; i++) n += (ntohl(t->Table[i].Address.Ipv4.sin_addr.s_addr) >> 16) == 0x0A03;
                FreeMibTable(t);
            } else {
                DWORD size = sizeof buf; MIB_IPNETTABLE *t = (void *)buf;
                CHECK(GetIpNetTable(t, &size, FALSE) == 0);
                for (DWORD i = 0; i < t->dwNumEntries; i++) n += (ntohl(t->table[i].dwAddr) >> 16) == 0x0A03;
            }
            wrong += n != want;
        }
        printf("%s: %d of %d tables wrong\n", how[k], wrong, calls);
        CHECK(wrong == 0);
    }
}

/* ------------------------------------------------------------------ more than 256 processes */
static void processes(int want)
{
    static ULONG ids[4096]; ULONG n = 0, me = 0; char line[16]; IDebugClient *c = NULL;
    printf("ready\n");
    CHECK(fgets(line, sizeof line, stdin) != NULL);   /* (the script has made them) */
    CHECK(FN(LoadLibraryA("dbgeng.dll"), "DebugCreate", HRESULT, REFIID, void **)(&IID_IDebugClient, (void **)&c) == S_OK && c);
    if (!c) return;
    CHECK(c->lpVtbl->GetRunningProcessSystemIds(c, 0, ids, 4096, &n) == S_OK);
    for (ULONG i = 0; i < n && i < 4096; i++) me += ids[i] == GetCurrentProcessId();
    printf("GetRunningProcessSystemIds: %lu\n", n);
    CHECK(n > (ULONG)want && me == 1);
    c->lpVtbl->Release(c);
}

int main(int argc, char **argv)
{
    WSADATA wd; WSAStartup(0x202, &wd);
    setvbuf(stdout, NULL, _IONBF, 0);
    char id[16]; const char *what = argc > 1 ? argv[1] : "";
    if (!getenv("TT_LL_ID")) { snprintf(id, sizeof id, "%lu", GetCurrentProcessId()); SetEnvironmentVariableA("TT_LL_ID", id); _putenv_s("TT_LL_ID", id); }
    ready = ev("ready"); go = ev("go"); stop = ev("stop");
    if (!strcmp(what, "storm")) return socket_storm(atoi(argv[2]), atoi(argv[3]));
    if (!strcmp(what, "helper")) return helper();
    if (!strcmp(what, "modstorm")) return module_storm();
    if (!strcmp(what, "quiet")) return list_broken(0);
    if (!strcmp(what, "broken")) return list_broken(1);
    if (!strcmp(what, "names")) return list_of_names();
    if (!strcmp(what, "relinked")) return list_broken(2);
    if (!strcmp(what, "tables")) {
        tables_agree();
        sockets("UDP", 0, 120, 0, 400);
        sockets("UDP, one port", 0, 120, 20123, 400);
        sockets("UDP, 400 sockets", 0, 400, 0, 400);
        sockets("TCP listeners", 1, 120, 0, 400);
        owners();
    } else if (!strcmp(what, "modules")) modules();
    else if (!strcmp(what, "values")) values();
    else if (!strcmp(what, "processes")) processes(argc > 2 ? atoi(argv[2]) : 300);
    else if (!strcmp(what, "routes")) routes(atoi(argv[2]));
    else CHECK(!"which part?");
    if (!fails) puts("TEST_LIVE_LISTS_1440 OK");
    return fails != 0;
}
