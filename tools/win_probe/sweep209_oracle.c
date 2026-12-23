/*
 * sweep209_oracle.c - suite "q1440held3": questions 189, 223 (values of awmsg), 229, 230, 232, 233, 234 and 240.
 *   udp, udplines  a UDP socket after connect(AF_UNSPEC); the lines of tests/wave_879.c
 *   renlen         NtSetInformationFile(FileRenameInformation, Ex) with a name longer than the buffer or a buffer smaller than the structure
 *   ren40          40 renames in a row with a heap block that ends with the name, no NUL behind it
 *   load           a 32-bit process loads a DLL by plain name, by System32 and by SysWOW64: every way to read the path, inside and outside
 *   safearray      SafeArrayCopyData onto itself, SafeArrayGetElement into its own cell
 *   jump           (x86) a jump out of a callback that leaves fs:[0] alone, then RaiseException inside __try
 *   classes        CoCreateInstance(CLSCTX_INPROC_SERVER) of classes that live in another process
 *   awvalue        what Windows gives where lines of codepage.c awmsg fail
 * Frame and output: see q1440.h.
 */
#define COBJMACROS
#include <winsock2.h>
#include <ws2tcpip.h>
#include "q1440.h"
#include <psapi.h>
#include <ole2.h>
#include <oleauto.h>
#include <mmsystem.h>
#ifdef _MSC_VER
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "oleaut32.lib")
#pragma comment(lib, "psapi.lib")
#pragma comment(lib, "winmm.lib")
#endif
#include "lines17.h"
#include "lines17/awmsg.inc"
#define SAY(...) snprintf(o + strlen(o), sizeof o - strlen(o), __VA_ARGS__)
typedef LONG NTS;

/* ==== 234 ==== */
static struct sockaddr_in peer_at; static SOCKET peer_s;
static const char *name_of(SOCKET s, USHORT *port)      /* address and whether the port is the one of before */
{
    static char t[4][60]; static int k; char *r = t[k++ & 3]; struct sockaddr_in a; int l = sizeof a; memset(&a, 0, sizeof a);
    if (getsockname(s, (struct sockaddr *)&a, &l)) { sprintf(r, "error_%d", WSAGetLastError()); return r; }
    sprintf(r, "%s:%s", a.sin_addr.s_addr == 0 ? "0.0.0.0" : a.sin_addr.s_addr == htonl(INADDR_LOOPBACK) ? "127.0.0.1" : "another", !a.sin_port ? "0" : !*port ? "a_port" : a.sin_port == *port ? "the_same_port" : "another_port"); if (a.sin_port) *port = a.sin_port; return r;
}
static void grp_udp(int arg)
{
    static const char *const kn[] = { "autobound_by_connect", "autobound_by_sendto", "bound_to_127.0.0.1:0", "bound_to_0.0.0.0:0", "bound_to_a_port" }, *const un[] = { "AF_UNSPEC", "AF_UNSPEC_length_2", "NULL_length_0", "AF_INET_0.0.0.0:0" }, *const an[] = { "recvfrom", "bind_127.0.0.1:0", "bind_the_own_name", "sendto", "connect_again" }; int k, u, a; WSADATA wd; (void)arg; WSAStartup(MAKEWORD(2, 2), &wd);
    peer_s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP); memset(&peer_at, 0, sizeof peer_at); peer_at.sin_family = AF_INET; peer_at.sin_addr.s_addr = htonl(INADDR_LOOPBACK); { int l = sizeof peer_at; DWORD to = 1000; bind(peer_s, (struct sockaddr *)&peer_at, sizeof peer_at); getsockname(peer_s, (struct sockaddr *)&peer_at, &l); setsockopt(peer_s, SOL_SOCKET, SO_RCVTIMEO, (char *)&to, sizeof to); }
    for (k = 0; k < 5; k++) for (u = 0; u < 4; u++) for (a = 0; a < 5; a++) if (CASE("%s.%s.%s", kn[k], un[u], an[a])) {
        SOCKET s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP); struct sockaddr_in b, f; int l = sizeof f, r, e; char o[900] = "", d[16]; USHORT port = 0; u_long nb = 1; BYTE un0[sizeof b];
        memset(&b, 0, sizeof b); b.sin_family = AF_INET; b.sin_addr.s_addr = k == 3 ? 0 : htonl(INADDR_LOOPBACK); ioctlsocket(s, FIONBIO, &nb);
        if (k == 4) { int p; r = -1; for (p = 49200; p < 49300 && r; p++) { b.sin_port = htons((USHORT)p); r = bind(s, (struct sockaddr *)&b, sizeof b); } SAY("bind=%d ", r); } else if (k >= 2) SAY("bind=%d ", bind(s, (struct sockaddr *)&b, sizeof b));
        else if (k == 1) SAY("sendto=%d ", sendto(s, "x", 1, 0, (struct sockaddr *)&peer_at, sizeof peer_at));
        if (k) SAY("name=%s ", name_of(s, &port));
        SAY("connect=%d ", connect(s, (struct sockaddr *)&peer_at, sizeof peer_at)); SAY("name=%s ", name_of(s, &port));
        memset(un0, 0, sizeof un0); if (u == 3) *(USHORT *)un0 = AF_INET; WSASetLastError(0); r = connect(s, u == 2 ? NULL : (struct sockaddr *)un0, u == 1 ? 2 : u == 2 ? 0 : (int)sizeof un0); e = r ? WSAGetLastError() : 0; SAY("disconnect=%d(%d) name=%s ", r, e, name_of(s, &port));
        r = getpeername(s, (struct sockaddr *)&f, &l); SAY("getpeername=%d(%d) then: ", r, r ? WSAGetLastError() : 0);
        l = sizeof f; g_exc = 0;
        if (a == 0) r = recvfrom(s, d, sizeof d, 0, (struct sockaddr *)&f, &l); else if (a == 1) { memset(&b, 0, sizeof b); b.sin_family = AF_INET; b.sin_addr.s_addr = htonl(INADDR_LOOPBACK); r = bind(s, (struct sockaddr *)&b, sizeof b); }
        else if (a == 2) { int m = sizeof b; getsockname(s, (struct sockaddr *)&b, &m); r = bind(s, (struct sockaddr *)&b, sizeof b); } else if (a == 3) r = sendto(s, "ab", 2, 0, (struct sockaddr *)&peer_at, sizeof peer_at); else r = connect(s, (struct sockaddr *)&peer_at, sizeof peer_at);
        g_ret = r; g_err = r < 0 ? (DWORD)WSAGetLastError() : SEED; SAY("name=%s ", name_of(s, &port));
        /* does something that is sent to its name arrive afterwards? */
        { struct sockaddr_in me; int m = sizeof me; if (!getsockname(s, (struct sockaddr *)&me, &m) && me.sin_port) { if (!me.sin_addr.s_addr) me.sin_addr.s_addr = htonl(INADDR_LOOPBACK); sendto(peer_s, "hi", 2, 0, (struct sockaddr *)&me, sizeof me); Sleep(30); l = sizeof f; r = recvfrom(s, d, sizeof d, 0, (struct sockaddr *)&f, &l); SAY("a_datagram_to_it=%d(%d)", r, r < 0 ? WSAGetLastError() : 0); } else SAY("a_datagram_to_it=no_port"); }
        ROW("%s", o); closesocket(s); { nb = 1; ioctlsocket(peer_s, FIONBIO, &nb); while (recvfrom(peer_s, d, sizeof d, 0, NULL, NULL) > 0) { } nb = 0; ioctlsocket(peer_s, FIONBIO, &nb); }
    }
}
static void lines_879(SOCKET u, SOCKET c, struct sockaddr_in sa)
{
    struct sockaddr_in from; int fromlen; char buf[64];
#include "lines17/udp879.inc"
#line 69 "sweep209_oracle.c"
}
static void grp_udplines(int arg)
{
    WSADATA wd; (void)arg; WSAStartup(MAKEWORD(2, 2), &wd);
    if (CASE("wave_879")) {
        SOCKET u = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP), c = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP); struct sockaddr_in sa; int l = sizeof sa; DWORD to = 1000; memset(&sa, 0, sizeof sa); sa.sin_family = AF_INET; sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        bind(u, (struct sockaddr *)&sa, sizeof sa); getsockname(u, (struct sockaddr *)&sa, &l); setsockopt(u, SOL_SOCKET, SO_RCVTIMEO, (char *)&to, sizeof to); t_begin(0); lines_879(u, c, sa); t_end(""); NEXT_PROCESS();
    }
}

/* ==== 232, 233 ==== */
static const char *left_in(const WCHAR *dir)            /* the one name in the directory */
{
    static char t[160]; WCHAR q[MAX_PATH]; WIN32_FIND_DATAW f; HANDLE h; int n = 0; _snwprintf(q, MAX_PATH, L"%ls\\*", dir); h = FindFirstFileW(q, &f); t[0] = 0; if (h == INVALID_HANDLE_VALUE) return "no_directory";
    do if (f.cFileName[0] != L'.') { size_t i, l = wcslen(f.cFileName); if (n++) continue; sprintf(t, "%u_characters:", (unsigned)l); for (i = 0; i < l && i < 28; i++) sprintf(t + strlen(t), f.cFileName[i] > 32 && f.cFileName[i] < 127 ? "%c" : "{%04X}", f.cFileName[i]); } while (FindNextFileW(h, &f)); FindClose(h); if (n > 1) strcat(t, "_and_more"); return n ? t : "nothing";
}
static void empty(const WCHAR *dir) { WCHAR q[MAX_PATH]; WIN32_FIND_DATAW f; HANDLE h; _snwprintf(q, MAX_PATH, L"%ls\\*", dir); h = FindFirstFileW(q, &f); if (h == INVALID_HANDLE_VALUE) return; do if (f.cFileName[0] != L'.') { _snwprintf(q, MAX_PATH, L"%ls\\%ls", dir, f.cFileName); DeleteFileW(q); } while (FindNextFileW(h, &f)); FindClose(h); }
#define OFF ((ULONG)offsetof(FILE_RENAME_INFO, FileName))
static void grp_renlen(int arg)
{
    /* name: 7 characters, `new.txt`, further `y` behind it; L is the length of the call, N the length of the name */
    static const struct { const char *n; int len; long name; } c[] = {
        { "Length_right.name_right", 14, 14 }, { "Length_right.name_1_beyond", 14, 15 }, { "Length_right.name_2_beyond", 14, 16 }, { "Length_right.name_4096_beyond", 14, 14 + 4096 }, { "Length_right.name_2_shorter", 14, 12 }, { "Length_right.name_1_shorter", 14, 13 },
        { "Length_right_plus_1.name_1_beyond", 15, 16 }, { "Length_1_less.name_right", 13, 14 }, { "Length_2_less.name_right", 12, 14 }, { "Length_ends_at_FileName.name_right", 0, 14 }, { "Length_ends_at_FileName.name_0", 0, 0 }, { "Length_ends_at_FileName.name_2", 0, 2 },
        { "Length_1_less_than_FileName.name_right", -1, 14 }, { "Length_1_less_than_FileName.name_2", -1, 2 }, { "Length_1_less_than_FileName.name_0", -1, 0 }, { "Length_8.name_right", -100, 14 }, { "Length_0.name_right", -200, 14 }, { "Length_of_the_structure.name_2", 1000, 2 }, { "Length_of_the_structure.name_4", 1000, 4 }, { "Length_1_less_than_the_structure.name_2", 999, 2 }, { "Length_1_less_than_the_structure.name_0", 999, 0 }, { "Length_of_the_structure.name_0", 1000, 0 }, { "Length_right.name_0", 14, 0 },
        { "ac_nt_parity_526.name_FFFFFFF0", 2000, (long)0xFFFFFFF0 }, { "ac_nt_parity_526.name_FFFFFFF4", 2000, (long)0xFFFFFFF4 }, { "ac_nt_parity_526.name_FFFFFFF8", 2000, (long)0xFFFFFFF8 }, { "ac_nt_parity_526.name_FFFFFFFC", 2000, (long)0xFFFFFFFC }, { "ac_nt_parity_526.name_FFFFFFFF", 2000, (long)0xFFFFFFFF }, { "ac_nt_parity_526.name_80000000", 2000, (long)0x80000000 }, { "ac_nt_parity_526.name_3", 2000, 3 } };
    PF(NTS, (WINAPI *si))(HANDLE, void *, void *, ULONG, ULONG) = GET(g_nt, "NtSetInformationFile"); int k, i; WCHAR d[MAX_PATH], p[MAX_PATH]; static ULONGLONG buf[1200]; (void)arg; path_in(d, L"rl"); CreateDirectoryW(d, NULL); _snwprintf(p, MAX_PATH, L"%ls\\old.txt", d);
    for (k = 0; k < 2; k++) for (i = 0; i < (int)(sizeof c / sizeof *c); i++) if (CASE("%s.%s", k ? "FileRenameInformationEx" : "FileRenameInformation", c[i].n)) {
        struct { ULONG Flags; HANDLE RootDirectory; ULONG FileNameLength; WCHAR FileName[64]; } ren; HANDLE h; FILE_RENAME_INFO *r = (FILE_RENAME_INFO *)buf; void *at = buf; ULONG len = c[i].len == 1000 ? (ULONG)sizeof *r : c[i].len == 999 ? (ULONG)sizeof *r - 1 : c[i].len == 2000 ? (ULONG)sizeof ren : c[i].len == -100 ? 8 : c[i].len == -200 ? 0 : (ULONG)((int)OFF + c[i].len); ULONG_PTR io[2] = { 0x55, 0x55 }; int j;
        empty(d); h = CreateFileW(p, GENERIC_READ | GENERIC_WRITE | DELETE, 7, NULL, CREATE_ALWAYS, 0, NULL); if (h == INVALID_HANDLE_VALUE) { SKIPROW("no_file"); continue; }
        if (c[i].len == 2000) { memset(&ren, 0, sizeof ren); wcscpy(ren.FileName, L"ren_ovf_526_dst.tmp"); ren.FileNameLength = (ULONG)c[i].name; at = &ren; }
        else { memset(buf, 0, sizeof buf); r->FileNameLength = (ULONG)c[i].name; for (j = 0; j < 2400; j++) r->FileName[j] = L'y'; memcpy(r->FileName, L"new.txt", 14); }
        CALL(si(h, io, at, len, k ? 65 : 10)); CloseHandle(h); g_err = SEED; ROWST("Length=FileName%+d left=%s", (int)len - (int)OFF, left_in(d));
    }
    empty(d); RemoveDirectoryW(d);
}
static void grp_ren40(int arg)
{
    static const char *const vn[] = { "exact_block", "exact_block.HEAP_ZERO_MEMORY", "sizeof_plus_name", "sizeof_plus_name.HEAP_ZERO_MEMORY", "exact_block.no_blocks_before", "exact_block.with_a_NUL_behind" }; int v, i, j; WCHAR d[MAX_PATH], p[MAX_PATH], to[MAX_PATH]; (void)arg; path_in(d, L"r40"); CreateDirectoryW(d, NULL); _snwprintf(p, MAX_PATH, L"%ls\\old.txt", d);
    for (v = 0; v < 6; v++) if (CASE("%s", vn[v])) {
        char pat[41] = "", o[900] = "", first[200] = ""; int exact = 0, longer = 0, refused = 0, other = 0; DWORD codes[8]; int cn[8], nc = 0; HANDLE hp = GetProcessHeap();
        for (i = 0; i < 40; i++) {
            WCHAR nm[60]; size_t bytes, size; FILE_RENAME_INFO *r; HANDLE h; void *b[24]; BOOL ok; DWORD e; const char *l; empty(d);
            for (j = 0; j < 5 + i; j++) nm[j] = (WCHAR)(L'a' + (i + j) % 26); nm[j] = 0; _snwprintf(to, MAX_PATH, L"%ls\\%ls", d, nm); bytes = 2 * wcslen(to); size = (v == 2 || v == 3 ? sizeof *r : OFF) + bytes + (v == 5 ? 2 : 0);
            h = CreateFileW(p, GENERIC_READ | GENERIC_WRITE | DELETE, 7, NULL, CREATE_ALWAYS, 0, NULL); if (h == INVALID_HANDLE_VALUE) { pat[i] = '?'; continue; }
            if (v != 4) { for (j = 0; j < 24; j++) { b[j] = HeapAlloc(hp, 0, size); memset(b[j], 0xCC, size); } for (j = 0; j < 24; j++) HeapFree(hp, 0, b[j]); }
            r = HeapAlloc(hp, v == 1 || v == 3 ? HEAP_ZERO_MEMORY : 0, size); r->ReplaceIfExists = TRUE; r->RootDirectory = NULL; r->FileNameLength = (DWORD)bytes; memcpy(r->FileName, to, bytes + (v == 5 ? 2 : 0)); SetLastError(SEED);
            ok = SetFileInformationByHandle(h, FileRenameInfo, r, (DWORD)size); e = GetLastError(); HeapFree(hp, 0, r); CloseHandle(h); l = left_in(d);
            if (!ok) { pat[i] = 'E'; refused++; for (j = 0; j < nc && codes[j] != e; j++) ; if (j == nc && nc < 8) { codes[nc] = e; cn[nc++] = 0; } if (j < 8) cn[j]++; } else if (GetFileAttributesW(to) != INVALID_FILE_ATTRIBUTES) { pat[i] = '='; exact++; } else { unsigned n = 0; sscanf(l, "%u", &n); if (n > wcslen(nm)) { pat[i] = '+'; longer++; } else { pat[i] = 'x'; other++; } if (!first[0]) snprintf(first, sizeof first, "name_%d_became_%s", 5 + i, l); }
        }
        SAY("exact=%d longer=%d other=%d refused=%d errors:", exact, longer, other, refused); for (j = 0; j < nc; j++) SAY("%lu*%d ", (unsigned long)codes[j], cn[j]); g_ret = exact; g_exc = 0; g_err = SEED; ROW("%s name_length_5_to_44=%s %s", o, pat, first); NEXT_PROCESS();
    }
    empty(d); RemoveDirectoryW(d);
}

/* ==== 240 ==== */
static const char *u8(const WCHAR *w) { static char t[4][300]; static int k; char *r = t[k++ & 3]; int i; for (i = 0; w[i] && i < 298; i++) r[i] = (char)(w[i] < 128 ? w[i] : '?'); r[i] = 0; return r; }
static const char *tail(const WCHAR *w) { const WCHAR *p; for (p = w; *p && _wcsnicmp(p, L"\\Windows\\", 9); p++) { } return u8(*p ? p : w); }       /* the device's number is left out */
static const WCHAR *full_name(HMODULE m)       /* LDR_DATA_TABLE_ENTRY.FullDllName of this process */
{
#ifdef _WIN64
    const BYTE *peb = (const BYTE *)__readgsqword(0x60), *ldr = *(const BYTE **)(peb + 0x18); LIST_ENTRY *hd = (LIST_ENTRY *)(ldr + 0x10), *e; for (e = hd->Flink; e != hd; e = e->Flink) if (*(HMODULE *)((BYTE *)e + 0x30) == m) return *(WCHAR **)((BYTE *)e + 0x50);
#else
    const BYTE *peb = (const BYTE *)(ULONG_PTR)__readfsdword(0x30), *ldr = *(const BYTE **)(peb + 0xC); LIST_ENTRY *hd = (LIST_ENTRY *)(ldr + 0xC), *e; for (e = hd->Flink; e != hd; e = e->Flink) if (*(HMODULE *)((BYTE *)e + 0x18) == m) return *(WCHAR **)((BYTE *)e + 0x28);
#endif
    return L"none";
}
static const WCHAR *const l_dll[3][3] = { { L"ddraw.dll", L"C:\\Windows\\System32\\ddraw.dll", L"C:\\Windows\\SysWOW64\\ddraw.dll" }, { L"wbemprox.dll", L"C:\\Windows\\System32\\wbem\\wbemprox.dll", L"C:\\Windows\\SysWOW64\\wbem\\wbemprox.dll" }, { L"user32.dll", L"C:\\Windows\\System32\\user32.dll", L"C:\\Windows\\SysWOW64\\user32.dll" } };
static const char *const l_sn[] = { "plain_name", "System32", "SysWOW64", "all_three_in_this_order", "SysWOW64_first_then_the_others" }, *const l_dn[] = { "ddraw", "wbemprox", "user32" };
static void l_paths(char *o, size_t on, HANDLE pr, HMODULE m)
{
    WCHAR w[600] = L""; DWORD n;
#define ADD(...) snprintf(o + strlen(o), on - strlen(o), __VA_ARGS__)
    if (pr == GetCurrentProcess()) { n = GetModuleFileNameW(m, w, 600); ADD("GetModuleFileNameW=%s FullDllName=%s ", n ? u8(w) : "none", u8(full_name(m))); w[0] = 0; }
    n = GetModuleFileNameExW(pr, m, w, 600); ADD("GetModuleFileNameExW=%s ", n ? u8(w) : "none"); w[0] = 0; n = GetMappedFileNameW(pr, m, w, 600); ADD("GetMappedFileNameW=...%s ", n ? tail(w) : "none");
}
static void grp_load(int arg)
{
    int d, s, i, k; (void)arg;
    for (d = 0; d < 3; d++) for (s = 0; s < 5; s++) if (CASE("inside.%s.%s", l_dn[d], l_sn[s])) {
        static const int seq[5][3] = { { 0, -1, -1 }, { 1, -1, -1 }, { 2, -1, -1 }, { 0, 1, 2 }, { 2, 1, 0 } }; HMODULE m[3] = { NULL, NULL, NULL }, first = NULL; char o[3000] = "";
        for (i = 0; i < 3 && seq[s][i] >= 0; i++) { SetLastError(SEED); m[i] = LoadLibraryW(l_dll[d][seq[s][i]]); if (!m[i]) { SAY("%s=error_%lu ", l_sn[seq[s][i]], GetLastError()); continue; } if (first && m[i] == first) SAY("%s=the_same_module ", l_sn[seq[s][i]]); else { SAY("%s: ", l_sn[seq[s][i]]); l_paths(o, sizeof o, GetCurrentProcess(), m[i]); } if (!first) first = m[i]; }
        for (k = 0; k < 3; k++) { HMODULE g; SetLastError(SEED); g = GetModuleHandleW(l_dll[d][k]); SAY("GetModuleHandleW(%s)=%s ", l_sn[k], !g ? "NULL" : g == first ? "the_module" : "another"); }
        g_ret = first != NULL; g_exc = 0; g_err = SEED; ROW("%s", o); NEXT_PROCESS();
    }
    /* a 32-bit cmd.exe of our own loads the DLL in a thread that this program starts there, and is then read from outside */
    for (d = 0; d < 3; d++) for (s = 0; s < 3; s++) if (CASE("outside.%s.%s", l_dn[d], l_sn[s])) {
        STARTUPINFOW si; PROCESS_INFORMATION pi; SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE }; HANDLE rd, wr, th; WCHAR c[] = L"C:\\Windows\\SysWOW64\\cmd.exe /c pause"; HMODULE ms[300], k32 = NULL, img; DWORD got = 0, j, rva = 0; char o[1500] = ""; void *mem; WCHAR w[MAX_PATH]; const BYTE *b; HMODULE before[300]; DWORD nb = 0, tries;
        CreatePipe(&rd, &wr, &sa, 0); SetHandleInformation(wr, HANDLE_FLAG_INHERIT, 0); memset(&si, 0, sizeof si); si.cb = sizeof si; si.dwFlags = STARTF_USESTDHANDLES; si.hStdInput = rd; if (!CreateProcessW(NULL, c, NULL, NULL, TRUE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi)) { SKIPROW("no_cmd"); NEXT_PROCESS(); }
        for (tries = 0; tries < 100 && !k32; tries++) { Sleep(20); if (EnumProcessModulesEx(pi.hProcess, ms, sizeof ms, &got, LIST_MODULES_32BIT)) for (j = 0; j < got / sizeof *ms && j < 300; j++) if (GetModuleBaseNameW(pi.hProcess, ms[j], w, MAX_PATH) && !_wcsicmp(w, L"kernel32.dll")) k32 = ms[j]; }
        Sleep(150);
#ifdef _WIN64
        img = LoadLibraryExW(L"C:\\Windows\\SysWOW64\\kernel32.dll", NULL, LOAD_LIBRARY_AS_IMAGE_RESOURCE); b = (const BYTE *)((ULONG_PTR)img & ~(ULONG_PTR)3);
        if (b && ((const IMAGE_NT_HEADERS32 *)(b + ((const IMAGE_DOS_HEADER *)b)->e_lfanew))->OptionalHeader.DataDirectory[0].Size) { const IMAGE_NT_HEADERS32 *nt = (const IMAGE_NT_HEADERS32 *)(b + ((const IMAGE_DOS_HEADER *)b)->e_lfanew); const IMAGE_EXPORT_DIRECTORY *ex = (const IMAGE_EXPORT_DIRECTORY *)(b + nt->OptionalHeader.DataDirectory[0].VirtualAddress); for (j = 0; j < ex->NumberOfNames; j++) if (!strcmp((const char *)b + ((const DWORD *)(b + ex->AddressOfNames))[j], "LoadLibraryW")) rva = ((const DWORD *)(b + ex->AddressOfFunctions))[((const WORD *)(b + ex->AddressOfNameOrdinals))[j]]; }
#else
        (void)img; (void)b; rva = (DWORD)((BYTE *)GetProcAddress(g_k32, "LoadLibraryW") - (BYTE *)g_k32);
#endif
        if (!k32 || !rva) { TerminateProcess(pi.hProcess, 0); g_ret = 0; g_err = GetLastError(); g_exc = 0; ROW("NOT_REACHED: kernel32=%d LoadLibraryW=%d", k32 != NULL, rva != 0); NEXT_PROCESS(); }
        EnumProcessModulesEx(pi.hProcess, before, sizeof before, &nb, LIST_MODULES_32BIT); mem = VirtualAllocEx(pi.hProcess, NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE); WriteProcessMemory(pi.hProcess, mem, l_dll[d][s], 2 * (wcslen(l_dll[d][s]) + 1), NULL);
        CALL((th = CreateRemoteThread(pi.hProcess, NULL, 0, (LPTHREAD_START_ROUTINE)((BYTE *)k32 + rva), mem, 0, NULL)) != NULL);
        if (th) { DWORD x = 0, wt = WaitForSingleObject(th, 5000); GetExitCodeThread(th, &x); SAY("wait=%lu loaded=%d ", wt, x && x != STILL_ACTIVE); if (x && x != STILL_ACTIVE) { int fresh = 1; for (j = 0; j < nb / sizeof *before && j < 300; j++) if (before[j] == (HMODULE)(ULONG_PTR)x) fresh = 0; SAY("already_there=%d ", !fresh); l_paths(o, sizeof o, pi.hProcess, (HMODULE)(ULONG_PTR)x); } }
        TerminateProcess(pi.hProcess, 0); ROW("%s", o); NEXT_PROCESS();
    }
}

/* ==== 229 ==== */
static const char *cells(SAFEARRAY *a, VARTYPE t, void **was)
{
    static char r[2][300]; static int k; char *o = r[k++ & 1]; int i; o[0] = 0;
    for (i = 0; i < 3; i++) { VARIANT *v = (VARIANT *)a->pvData + i; BSTR b = t == VT_BSTR ? ((BSTR *)a->pvData)[i] : v->vt == VT_BSTR ? v->bstrVal : NULL; char s[40]; int j; if (t == VT_VARIANT && v->vt != VT_BSTR) { sprintf(o + strlen(o), "[vt=%u value=%ld] ", v->vt, v->lVal); continue; } s[0] = 0; if (b) for (j = 0; j < 12 && b[j]; j++) sprintf(s + strlen(s), b[j] > 32 && b[j] < 127 ? "%c" : "?", b[j]); sprintf(o + strlen(o), "[%s %s] ", b ? s : "NULL", b == was[i] ? "the_same_BSTR" : "a_new_BSTR"); }
    return o;
}
static void grp_safearray(int arg)
{
    static const char *const cn[] = { "CopyData_onto_itself", "CopyData_between_two_descriptors_of_one_block", "CopyData_between_two_arrays", "GetElement_1_into_its_own_cell", "GetElement_1_into_cell_0", "PutElement_1_from_its_own_cell", "PutElement_1_from_cell_0" }; int t, c, i; (void)arg;
    for (t = 0; t < 3; t++) for (c = 0; c < 7; c++) if (CASE("%s.%s", t == 0 ? "BSTR" : t == 1 ? "VARIANT_of_BSTR" : "VARIANT_of_I4", cn[c])) {
        SAFEARRAY *a = SafeArrayCreateVector(t ? VT_VARIANT : VT_BSTR, 0, 3), *b = NULL; void *was[3] = { NULL, NULL, NULL }; static const WCHAR *const tx[] = { L"one", L"second", L"third_text" }; LONG ix = 1; BYTE *base = a->pvData; UINT cb = a->cbElements; const char *after, *src; HRESULT hr;
        for (i = 0; i < 3; i++) { if (t == 2) { ((VARIANT *)a->pvData)[i].vt = VT_I4; ((VARIANT *)a->pvData)[i].lVal = 100 + i; continue; } was[i] = SysAllocString(tx[i]); if (t) { ((VARIANT *)a->pvData)[i].vt = VT_BSTR; ((VARIANT *)a->pvData)[i].bstrVal = was[i]; } else ((BSTR *)a->pvData)[i] = was[i]; }
        if (c == 1) { SafeArrayAllocDescriptorEx(t ? VT_VARIANT : VT_BSTR, 1, &b); b->cbElements = cb; b->rgsabound[0].cElements = 3; b->pvData = a->pvData; } else if (c == 2) b = SafeArrayCreateVector(t ? VT_VARIANT : VT_BSTR, 0, 3);
        switch (c) { case 0: CALL(SafeArrayCopyData(a, a)); break; case 1: case 2: CALL(SafeArrayCopyData(a, b)); break; case 3: CALL(SafeArrayGetElement(a, &ix, base + cb)); break; case 4: CALL(SafeArrayGetElement(a, &ix, base)); break; case 5: CALL(SafeArrayPutElement(a, &ix, t ? (void *)(base + cb) : *(void **)(base + cb))); break; default: CALL(SafeArrayPutElement(a, &ix, t ? (void *)base : *(void **)base)); }
        hr = (HRESULT)g_ret; (void)hr; g_err = SEED; if (g_exc) { ROWST("raised"); NEXT_PROCESS(); }
        after = cells(c == 2 ? b : a, t ? VT_VARIANT : VT_BSTR, was); src = c == 2 ? cells(a, t ? VT_VARIANT : VT_BSTR, was) : ""; ROWST("%s%s%s", after, c == 2 ? "source: " : "", src); NEXT_PROCESS();
    }
}

/* ==== 189 ==== */
static void grp_classes(int arg)
{
    static const struct { const char *n; GUID c; } cl[] = { { "UnsecuredApartment", { 0x49bd2028, 0x1523, 0x11d1, { 0xad, 0x79, 0, 0xc0, 0x4f, 0xd8, 0xfd, 0xff } } }, { "SpSharedRecognizer", { 0x3bee4890, 0x4fe9, 0x4a37, { 0x8c, 0x1e, 0x5e, 0x7e, 0x12, 0x79, 0x1c, 0x1f } } }, { "MsiServer", { 0x000c101c, 0, 0, { 0xc0, 0, 0, 0, 0, 0, 0, 0x46 } } },
        { "InternetExplorerManager", { 0xdf4fcc34, 0x067a, 0x4e0a, { 0x83, 0x52, 0x4a, 0x1a, 0x50, 0x95, 0x34, 0x6e } } }, { "NetworkListManager", { 0xdcb00c01, 0x570f, 0x4a9b, { 0x8d, 0x69, 0x19, 0x9f, 0xdb, 0xa5, 0x72, 0x3b } } } }; static const GUID iu = { 0, 0, 0, { 0xc0, 0, 0, 0, 0, 0, 0, 0x46 } }; static const struct { const char *n; DWORD x; } cx[] = { { "INPROC_SERVER", 1 }, { "INPROC_HANDLER", 2 }, { "LOCAL_SERVER", 4 }, { "ALL", 23 } }; int i, x, a; (void)arg;
    for (a = 0; a < 2; a++) for (i = 0; i < 5; i++) for (x = 0; x < 4; x++) if (CASE("%s.%s.%s", cl[i].n, cx[x].n, a ? "MTA" : "STA")) { void *u = (void *)1; CoInitializeEx(NULL, a ? COINIT_MULTITHREADED : COINIT_APARTMENTTHREADED); CALL(CoCreateInstance(&cl[i].c, NULL, cx[x].x, &iu, &u)); g_err = SEED; ROWST("output=%s", !u ? "NULL" : u == (void *)1 ? "untouched" : "object"); if (u && u != (void *)1) IUnknown_Release((IUnknown *)u); NEXT_PROCESS(); }
}

/* ==== 230 ==== */
#if defined(_M_IX86) || defined(__i386__)
void *raw_jb[6];
#ifdef _MSC_VER
static __declspec(naked) int __cdecl raw_set(void) { __asm { mov eax, [esp] } __asm { mov raw_jb[0], eax } __asm { lea eax, [esp + 4] } __asm { mov raw_jb[4], eax } __asm { mov raw_jb[8], ebp } __asm { mov raw_jb[12], ebx } __asm { mov raw_jb[16], esi } __asm { mov raw_jb[20], edi } __asm { xor eax, eax } __asm { ret } }
static __declspec(naked) void __cdecl raw_jump(void) { __asm { mov ebp, raw_jb[8] } __asm { mov ebx, raw_jb[12] } __asm { mov esi, raw_jb[16] } __asm { mov edi, raw_jb[20] } __asm { mov esp, raw_jb[4] } __asm { mov eax, 1 } __asm { jmp raw_jb[0] } }
#else
int raw_set(void) __attribute__((returns_twice)); void raw_jump(void) __attribute__((noreturn));
__asm__(".globl _raw_set\n_raw_set: movl (%esp),%eax\n movl %eax,_raw_jb\n leal 4(%esp),%eax\n movl %eax,_raw_jb+4\n movl %ebp,_raw_jb+8\n movl %ebx,_raw_jb+12\n movl %esi,_raw_jb+16\n movl %edi,_raw_jb+20\n xorl %eax,%eax\n ret\n"
        ".globl _raw_jump\n_raw_jump: movl _raw_jb+8,%ebp\n movl _raw_jb+12,%ebx\n movl _raw_jb+16,%esi\n movl _raw_jb+20,%edi\n movl _raw_jb+4,%esp\n movl $1,%eax\n jmp *_raw_jb\n");
#endif
static volatile int j_on; static HWND j_w; static HMMIO j_mm; static HANDLE j_go; static HHOOK j_hk;
static LRESULT CALLBACK j_proc(HWND h, UINT m, WPARAM a, LPARAM b) { if (j_on == 1 && (m == WM_APP || m == WM_WINDOWPOSCHANGING)) { j_on = 0; raw_jump(); } return DefWindowProcA(h, m, a, b); }
static LRESULT CALLBACK j_hook(int c, WPARAM a, LPARAM b) { if (j_on == 2) { j_on = 0; raw_jump(); } return CallNextHookEx(j_hk, c, a, b); }
static LRESULT CALLBACK j_io(LPSTR i, UINT m, LPARAM a, LPARAM b) { (void)i; (void)a; if (m == MMIOM_READ && j_on == 1) { j_on = 0; raw_jump(); } return m == MMIOM_READ ? b : 0; }
static DWORD WINAPI j_sender(void *p) { (void)p; WaitForSingleObject(j_go, 5000); SendMessageTimeoutA(j_w, WM_APP, 0, 0, SMTO_NORMAL, 300, 0); return 0; }
static void j_do(int k)
{
    if (k == 0 || k == 3) SendMessageA(j_w, WM_APP, 0, 0); else if (k == 1) { static int n; SetWindowPos(j_w, 0, 0, 0, 50 + ++n, 60, SWP_NOZORDER | SWP_NOACTIVATE); } else if (k == 2) { char b[4]; mmioRead(j_mm, b, 4); }
    else if (k == 4) { MSG m; HANDLE t = CreateThread(0, 0, j_sender, 0, 0, 0); DWORD e = GetTickCount() + 600; SetEvent(j_go); while (GetTickCount() < e) { PeekMessageA(&m, 0, 0, 0, 0); if (!WaitForSingleObject(t, 0)) break; MsgWaitForMultipleObjects(1, &t, FALSE, 100, QS_ALLINPUT); } }
    else { MSG m; PostMessageA(j_w, WM_APP, 0, 0); GetMessageA(&m, j_w, WM_APP, WM_APP); DispatchMessageA(&m); }
}
#ifdef _MSC_VER
#define NOINLINE __declspec(noinline)
#else
#define NOINLINE __attribute__((noinline))
#endif
static NOINLINE int j_out(int k) { volatile int r = 1; j_on = k == 3 ? 2 : 1; if (!raw_set()) { j_do(k); r = 0; } return r; }
static NOINLINE void j_trash(void) { volatile char b[60000]; size_t i; for (i = 0; i < sizeof b; i++) b[i] = 0x41; }
static volatile int j_jumped; static volatile DWORD j_after, j_own;
#ifndef _MSC_VER
struct rec { DWORD next; void *h; };
static int __cdecl j_take(EXCEPTION_RECORD *r, void *f, CONTEXT *c, void *d) { (void)f; (void)c; (void)d; if (r->ExceptionFlags & 6) return 1; g_ret = 1; g_exc = 0; g_err = SEED; ROW("the outer handler is reached, jumped=%d fs0=%s", j_jumped, j_after == j_own ? "the_own_record" : "a_record_of_the_frames_that_were_left"); NEXT_PROCESS(); return 1; }
#endif
static NOINLINE void j_run(int k, int how)
{
#ifdef _MSC_VER
    __try { j_own = __readfsdword(0);
#else
    struct rec r = { __readfsdword(0), (void *)j_take }; __writefsdword(0, (DWORD)&r); j_own = (DWORD)&r; {
#endif
        j_jumped = j_out(k); j_after = __readfsdword(0); if (how == 1) j_trash(); if (how == 2) { j_do(k); j_do(k); } if (how == 3) { int *volatile z = NULL; *z = 1; }
        RaiseException(0xE0001234, 0, 0, NULL); g_ret = 0; g_exc = 0; g_err = SEED; ROW("RaiseException came back"); NEXT_PROCESS();
    }
#ifdef _MSC_VER
    __except (EXCEPTION_EXECUTE_HANDLER) { g_ret = 1; g_exc = 0; g_err = SEED; ROW("the outer handler is reached, jumped=%d fs0=%s", j_jumped, j_after == j_own ? "the_own_record" : "a_record_of_the_frames_that_were_left"); NEXT_PROCESS(); }
#endif
}
static LONG WINAPI j_last(EXCEPTION_POINTERS *x) { g_ret = 0; g_exc = 0; g_err = SEED; ROW("NOT reached: the unhandled exception filter gets %08lX, jumped=%d", (unsigned long)x->ExceptionRecord->ExceptionCode, j_jumped); NEXT_PROCESS(); return 1; }
static void grp_jump(int arg)
{
    static const char *const kn[] = { "window_procedure.SendMessage", "window_procedure.SetWindowPos", "mmio_procedure", "hook_WH_CALLWNDPROC", "message_sent_by_another_thread", "window_procedure.DispatchMessage" }, *const hn[] = { "raise_at_once", "stack_overwritten_before", "the_same_calls_again_before", "access_violation" }; int k, h; (void)arg;
    for (k = 0; k < 6; k++) for (h = 0; h < 4; h++) if (CASE("%s.%s", kn[k], hn[h])) {
        WNDCLASSA c; MMIOINFO i; memset(&i, 0, sizeof i); i.pIOProc = j_io; memset(&c, 0, sizeof c); c.lpfnWndProc = j_proc; c.hInstance = GetModuleHandleA(NULL); c.lpszClassName = "q1440jump"; RegisterClassA(&c); SetUnhandledExceptionFilter(j_last); j_go = CreateEventA(0, 0, 0, 0);
        j_mm = mmioOpenA(NULL, &i, MMIO_READ); j_w = CreateWindowExA(0, "q1440jump", "j", WS_OVERLAPPEDWINDOW, 0, 0, 100, 100, 0, 0, c.hInstance, 0); if (k == 3) j_hk = SetWindowsHookExA(WH_CALLWNDPROC, j_hook, NULL, GetCurrentThreadId()); j_run(k, h);
    }
}
#else
static void grp_jump(int arg) { (void)arg; INFO("only_x86", "-"); }
#endif

/* ==== 223: the values behind lines of awmsg ==== */
static HWND av_w, av_a;
static const char *kind_of(WNDPROC p) { return !p ? "NULL" : p == aw_procw ? "the_W_procedure" : p == aw_proca ? "the_A_procedure" : (ULONG_PTR)p >> 16 == 0xFFFF || (ULONG_PTR)p >> 16 == 0xFFFFFFFF ? "a_handle" : "another_address"; }
static void av_make(void) { HINSTANCE inst = GetModuleHandleA(NULL); WNDCLASSW cw = { 0 }; WNDCLASSA ca = { 0 }; cw.lpfnWndProc = aw_procw; cw.hInstance = inst; cw.lpszClassName = L"aw_w"; ca.lpfnWndProc = aw_proca; ca.hInstance = inst; ca.lpszClassName = "aw_a"; RegisterClassW(&cw); RegisterClassA(&ca); av_w = CreateWindowExW(0, L"aw_w", L"\x20ACx", WS_OVERLAPPED, 0, 0, 10, 10, NULL, NULL, inst, NULL); av_a = CreateWindowExW(0, L"aw_a", L"\x20ACx", WS_OVERLAPPED, 0, 0, 10, 10, NULL, NULL, inst, NULL); }
static const char *hexw(const WCHAR *w) { static char t[2][80]; static int k; char *r = t[k++ & 1]; int i; r[0] = 0; for (i = 0; i < 8 && w[i]; i++) sprintf(r + strlen(r), "%04X ", w[i]); return r; }
static const char *hexa(const char *w) { static char t[2][80]; static int k; char *r = t[k++ & 1]; int i; r[0] = 0; for (i = 0; i < 8 && w[i]; i++) sprintf(r + strlen(r), "%02X ", (BYTE)w[i]); return r; }
static void grp_awvalue(int arg)
{
    static const char *const fn[] = { "SendMessageA.WM_GETTEXT", "GetWindowTextA", "SendMessageW.WM_GETTEXT", "GetWindowTextW" }; static const struct { const char *n; LONG_PTR v; } sz[] = { { "minus_1", -1 }, { "INT_MAX", INT_MAX }, { "40000000h", 0x40000000 }, { "3FFFFFFFh", 0x3FFFFFFF }, { "1000000h", 0x1000000 }, { "10000h", 0x10000 }, { "FFFFh", 0xFFFF }, { "8000h", 0x8000 }, { "4000", 4000 } };
    int f, s, l, w, i; static char big[400000]; static WCHAR txt[3001]; (void)arg; (void)test_awmsg; av_make(); if (!av_w || !av_a) { INFO("windows", "missing"); return; }
    for (i = 0; i < 3000; i++) txt[i] = (WCHAR)(L'a' + i % 26);
    for (w = 0; w < 2; w++) for (f = 0; f < 4; f++) for (s = 0; s < 9; s++) for (l = 0; l < 2; l++) if (CASE("%s.%s_window.size_%s.%s", fn[f], w ? "ANSI" : "Unicode", sz[s].n, l ? "3000_characters" : "2_characters")) {
        HWND h = w ? av_a : av_w; int n = (int)sz[s].v; size_t len, end; if (l) SetWindowTextW(h, txt); else SetWindowTextW(h, L"\x20ACx"); memset(big, 0x7f, sizeof big); aw_gettext_wp = 0x1234;
        switch (f) { case 0: CALL(SendMessageA(h, WM_GETTEXT, (WPARAM)sz[s].v, (LPARAM)big)); break; case 1: CALL(GetWindowTextA(h, big, n)); break; case 2: CALL(SendMessageW(h, WM_GETTEXT, (WPARAM)sz[s].v, (LPARAM)big)); break; default: CALL(GetWindowTextW(h, (WCHAR *)big, n)); }
        for (end = sizeof big; end && big[end - 1] == 0x7f; end--) ; len = f < 2 ? strnlen(big, sizeof big) : wcsnlen((WCHAR *)big, sizeof big / 2);
        ROW("text_length=%d bytes_written=%d starts=%s procedure_saw_wParam=%llX", len > 100000 ? -1 : (int)len, (int)end, end ? f < 2 ? hexa(big) : hexw((WCHAR *)big) : "-", (unsigned long long)aw_gettext_wp);
    }
    { HWND ea = CreateWindowExA(0, "EDIT", "", WS_CHILD, 0, 0, 100, 30, av_a, NULL, NULL, NULL), ew = CreateWindowExW(0, L"EDIT", L"", WS_CHILD, 0, 0, 100, 30, av_a, NULL, NULL, NULL); static const WORD z[] = { 0xFFFF, 0x8001, 0x8000, 0x7FFF, 0x4001, 0x4000, 64, 2 }; SetWindowTextW(ea, L"\x20ACx"); SetWindowTextW(ew, L"\x20ACx");
      for (w = 0; w < 2; w++) for (f = 0; f < 2; f++) for (s = 0; s < 8; s++) if (CASE("EM_GETLINE.%s_edit.SendMessage%s.size_%04X", w ? "ANSI" : "Unicode", f ? "W" : "A", z[s])) { HWND h = w ? ea : ew; memset(big, 0, sizeof big); *(WORD *)big = z[s]; CALL(f ? SendMessageW(h, EM_GETLINE, 0, (LPARAM)big) : SendMessageA(h, EM_GETLINE, 0, (LPARAM)big)); ROW("buffer=%s", f ? hexw((WCHAR *)big) : hexa(big)); } }
    for (i = 0; i < 8; i++) { static const char *const dn[] = { "DefWindowProcA_address", "DefWindowProcW_address", "DefMDIChildProcA_address", "DefMDIChildProcW_address" }, *const ds[] = { "DefWindowProcA", "DefWindowProcW", "DefMDIChildProcA", "DefMDIChildProcW" }; int wd = i & 1, x = i >> 1;
      if (CASE("%s.CallWindowProc%s.WM_SETTEXT.window_of_that_kind", dn[x], wd ? "W" : "A")) { WNDPROC p = (WNDPROC)GetProcAddress(GetModuleHandleW(L"user32.dll"), ds[x]); HWND h = wd ? av_w : av_a; WCHAR g[64] = L""; SetWindowTextW(h, L"before"); CALL(wd ? CallWindowProcW(p, h, WM_SETTEXT, 0, (LPARAM)L"\x20ACx") : CallWindowProcA(p, h, WM_SETTEXT, 0, (LPARAM)"\x80x")); GetWindowTextW(h, g, 64); ROW("text=%s", hexw(g)); } }
    for (i = 0; i < 3; i++) if (CASE("WM_GETDLGCODE.a_WM_CHAR_from_%s_to_an_ANSI_procedure", i == 0 ? "SendMessageW" : i == 1 ? "SendMessageA" : "SendMessageW_without_a_subclass")) { HWND st = CreateWindowExA(0, "STATIC", "", WS_CHILD, 0, 0, 10, 10, av_a, NULL, NULL, NULL); MSG m; memset(&m, 0, sizeof m); m.hwnd = st; m.message = WM_CHAR; m.wParam = i == 1 ? 0x80 : 0x20AC; aw_dlgcode_msg = 0; aw_dlgcode_wp = 0; if (i < 2) SetWindowLongPtrA(st, GWLP_WNDPROC, (LONG_PTR)aw_dlgcode_a); CALL(i == 1 ? SendMessageA(st, WM_GETDLGCODE, 0, (LPARAM)&m) : SendMessageW(st, WM_GETDLGCODE, 0, (LPARAM)&m)); ROW("the_procedure_saw_message=%X wParam=%llX afterwards=%llX", aw_dlgcode_msg, (unsigned long long)aw_dlgcode_wp, (unsigned long long)m.wParam); DestroyWindow(st); }
    for (i = 0; i < 4; i++) if (CASE("RegisterClass%s.lpfnWndProc_is_%s", i & 1 ? "W" : "A", i < 2 ? "a_procedure_handle" : "FFFF0FFF")) {
        WNDPROC p = i >= 2 ? (WNDPROC)(ULONG_PTR)0xFFFF0FFF : i & 1 ? (WNDPROC)GetWindowLongPtrW(av_a, GWLP_WNDPROC) : (WNDPROC)GetWindowLongPtrA(av_w, GWLP_WNDPROC); WNDCLASSA a; WNDCLASSW u; char o[900] = ""; LONGLONG r; DWORD e, x; HWND h; memset(&a, 0, sizeof a); memset(&u, 0, sizeof u); a.lpfnWndProc = u.lpfnWndProc = p; a.hInstance = u.hInstance = GetModuleHandleA(NULL); a.lpszClassName = "aw_h"; u.lpszClassName = L"aw_h";
        CALL((i & 1 ? RegisterClassW(&u) : RegisterClassA(&a)) != 0); r = g_ret; e = g_err; x = g_exc; SAY("handle_kind=%s ", kind_of(p));
        if (r) { WNDCLASSA ga; WNDCLASSW gw; memset(&ga, 0, sizeof ga); memset(&gw, 0, sizeof gw); GetClassInfoA(a.hInstance, "aw_h", &ga); GetClassInfoW(a.hInstance, L"aw_h", &gw); SAY("GetClassInfoA=%s W=%s ", kind_of(ga.lpfnWndProc), kind_of(gw.lpfnWndProc));
            if (i < 2) { h = NULL; aw_n = 0; TRY h = CreateWindowExA(0, "aw_h", "", WS_OVERLAPPED, 0, 0, 10, 10, NULL, NULL, a.hInstance, NULL); CATCH if (g_exc) SAY("CreateWindowExA=EXC:%08lX ", (unsigned long)g_exc); else if (!h) SAY("CreateWindowExA=error_%lu ", GetLastError()); else { SAY("window: unicode=%d GetWindowLongPtrA=%s W=%s GetClassLongPtrA=%s W=%s ", IsWindowUnicode(h), kind_of((WNDPROC)GetWindowLongPtrA(h, GWLP_WNDPROC)), kind_of((WNDPROC)GetWindowLongPtrW(h, GWLP_WNDPROC)), kind_of((WNDPROC)GetClassLongPtrA(h, GCLP_WNDPROC)), kind_of((WNDPROC)GetClassLongPtrW(h, GCLP_WNDPROC))); aw_n = 0; SetWindowTextW(h, L"\x20ACx"); SAY("SetWindowTextW: calls=%d procedure_got=%s|%s", aw_n, aw_n ? hexw(aw_log[0].text) : "-", aw_n ? hexa(aw_log[0].texta) : "-"); } } }
        g_ret = r; g_err = e; g_exc = x; ROW("%s", o); NEXT_PROCESS();
    }
    for (i = 0; i < 4; i++) if (CASE("CreateWindowEx%s.%s.riched20_not_loaded", i & 1 ? "W" : "A", i < 2 ? "RichEdit20W" : "RichEdit20A")) { HWND h; CALL((h = i & 1 ? CreateWindowExW(0, i < 2 ? L"RichEdit20W" : L"RichEdit20A", L"", WS_CHILD, 0, 0, 50, 20, av_a, NULL, NULL, NULL) : CreateWindowExA(0, i < 2 ? "RichEdit20W" : "RichEdit20A", "", WS_CHILD, 0, 0, 50, 20, av_a, NULL, NULL, NULL)) != NULL); { LONGLONG r = g_ret; ROW("riched20_loaded=%d unicode=%d", GetModuleHandleA("riched20.dll") != NULL, r ? IsWindowUnicode(h) : -1); } }
}

static const Group groups[] = { { "held3_env", grp_env, 0, 0, 5000 }, { "ren40", grp_ren40, 0, 0, 20000 }, { "udplines", grp_udplines, 0, 0, 10000 }, { "udp", grp_udp, 0, 0, 20000 }, { "load", grp_load, 0, 0, 30000 }, { "renlen", grp_renlen, 0, 0, 8000 }, { "safearray", grp_safearray, 0, 0, 10000 }, { "jump", grp_jump, 0, 0, 15000 }, { "classes", grp_classes, 0, 0, 25000 }, { "awvalue", grp_awvalue, 0, 0, 12000 } };
int main(int argc, char **argv) { (void)guarded; (void)t_quiet; return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440held3"); }
