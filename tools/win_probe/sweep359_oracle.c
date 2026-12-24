/*
 * sweep359_oracle.c - suite "q1440mem4": memory calls and single open questions.
 *   region   QueryVirtualMemoryInformation and NtQueryVirtualMemory class 3: flags, region size, commit size
 *   copy     ReadProcessMemory and WriteProcessMemory of a child when the second page may not be touched
 *   undo     MEM_RESET_UNDO in VirtualAlloc, VirtualAlloc2 and NtAllocateVirtualMemoryEx     place  placeholder calls with the handle of a child
 *   timer    timeSetEvent whose callback page loses its rights or is freed     pending  WinHTTP calls while an asynchronous WinHttpWriteData waits
 *   delay    ResolveDelayLoadedAPI: what the failure hooks are told     clock  the compositor clock functions of dcomp.dll     remote  RtlDecodeRemotePointer
 * Frame and output: q1440.h, q20.h.
 */
#include <winsock2.h>
#include "q20.h"
#include "bytes_run.inc"
#include <mmsystem.h>
#include <winhttp.h>
#ifdef _MSC_VER
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "winmm.lib")
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "winhttp.lib")
#endif
static void sv_work(int m) { (void)m; }
#define B64 (sizeof(void *) == 8)
#define RES 0x2000
#define COM 0x1000
#define PH 0x40000                       /* MEM_RESERVE_PLACEHOLDER */
#define UNDO 0x1000000
#define KB(ret, name, ...) ((ret (WINAPI *)(__VA_ARGS__))GET(GetModuleHandleW(L"kernelbase.dll"), name))
#define SA2(p, a, s, t, pr) KB(void *, "VirtualAlloc2", HANDLE, void *, SIZE_T, ULONG, ULONG, void *, ULONG)(p, a, s, t, pr, NULL, 0)
#define NTA(p, a, s, t, pr) NT(LONG, "NtAllocateVirtualMemoryEx", HANDLE, void **, SIZE_T *, ULONG, ULONG, void *, ULONG)(p, a, s, t, pr, NULL, 0)
static HANDLE twin(void) { WCHAR me[MAX_PATH]; STARTUPINFOW si; PROCESS_INFORMATION pi; GetModuleFileNameW(NULL, me, MAX_PATH); memset(&si, 0, sizeof si); si.cb = sizeof si; if (!CreateProcessW(me, NULL, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &si, &pi)) return NULL; return pi.hProcess; }

/* ==== region ==== */
typedef struct { void *base; ULONG prot, flags; SIZE_T size, commit, more[2]; } Reg;
static void region_row(const void *p, void *want, SIZE_T image)
{
    Reg r; SIZE_T n = 77; BOOL b; LONG s; memset(&r, 0x55, sizeof r); SetLastError(77); b = KB(BOOL, "QueryVirtualMemoryInformation", HANDLE, const void *, int, void *, SIZE_T, SIZE_T *)(GetCurrentProcess(), p, 0, &r, offsetof(Reg, more), &n); SAY("Win32=%d/%lu returned=%d", b, b ? 0 : GetLastError(), (int)n);
    if (b) { SAY(" base=%s protect=%lX flags=%08lX", r.base == want ? "right" : r.base ? "another" : "0", r.prot, r.flags); if (image) SAY(" size=%s commit=%s", r.size == image ? "SizeOfImage" : "another", !r.commit ? "0" : r.commit < image ? "less than the image" : "the image or more"); else SAY(" size=%lX commit=%lX", (ULONG)r.size, (ULONG)r.commit); }
    memset(&r, 0x55, sizeof r); n = 77; s = NT(LONG, "NtQueryVirtualMemory", HANDLE, const void *, int, void *, SIZE_T, SIZE_T *)(GetCurrentProcess(), p, 3, &r, sizeof r, &n); SAY("; class 3=%08lX returned=%d", s, (int)n); if (s >= 0) { SAY(" type=%08lX", r.flags); if (!image) SAY(" size=%lX commit=%lX", (ULONG)r.size, (ULONG)r.commit); SAY(" node/partition=%llX", (unsigned long long)r.more[0]); }
}
static void grp_region(int arg)
{
    static const char *const n[] = { "private.committed", "private.reserved", "private.partly_committed", "private.asked_in_the_middle", "private.committed.later_decommitted_page", "file_view.READWRITE", "file_view.offset_64K_length_8000", "file_view.WRITECOPY_one_page_written", "page_file_view.committed", "page_file_view.SEC_RESERVE.nothing_committed", "page_file_view.SEC_RESERVE.two_pages_committed", "image.program", "image.SEC_IMAGE_NO_EXECUTE_view", "placeholder", "placeholder.replaced", "free", "stack", "write_watch", "top_down", "PAGE_NOACCESS", "0", "kernel_address" }; int i; (void)arg;
    if (!GET(GetModuleHandleW(L"kernelbase.dll"), "QueryVirtualMemoryInformation")) { if (CASE("all")) SKIPROW("no QueryVirtualMemoryInformation"); return; }
    for (i = 0; i < 22; i++) if (CASE("%s", n[i])) { BYTE *p = NULL, *q; HANDLE f, s; WCHAR w[MAX_PATH]; DWORD k; o_[0] = 0;
        if (i < 5 || (i > 16 && i < 20)) { p = VirtualAlloc(NULL, 0x30000, RES | (i == 1 || i == 2 ? 0 : COM) | (i == 17 ? 0x200000 : i == 18 ? 0x100000 : 0), i == 19 ? PAGE_NOACCESS : PAGE_READWRITE); if (i == 2) VirtualAlloc(p + 0x4000, 0x3000, COM, PAGE_READWRITE); if (i == 4) VirtualFree(p + 0x5000, 0x1000, MEM_DECOMMIT); region_row(i == 3 ? p + 0x12345 : p, p, 0); }
        else if (i < 8) { { WCHAR nm[20]; _snwprintf(nm, 20, L"view%d.bin", i); path_in(w, nm); } f = CreateFileW(w, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL); SetFilePointer(f, 0x30000, NULL, FILE_BEGIN); SetEndOfFile(f); s = CreateFileMappingW(f, NULL, PAGE_READWRITE, 0, 0, NULL); p = MapViewOfFile(s, i == 7 ? FILE_MAP_COPY : FILE_MAP_WRITE, 0, i == 6 ? 0x10000 : 0, i == 6 ? 0x8000 : 0); if (i == 7 && p) p[0x1000] = 1; region_row(p, p, 0); }
        else if (i < 11) { s = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE | (i > 8 ? SEC_RESERVE : 0), 0, 0x30000, NULL); p = MapViewOfFile(s, FILE_MAP_WRITE, 0, 0, 0); if (i == 10) VirtualAlloc(p + 0x2000, 0x2000, COM, PAGE_READWRITE); region_row(p, p, 0); }
        else if (i == 11) { p = (BYTE *)GetModuleHandleW(NULL); region_row(p + 0x1000, p, ((IMAGE_NT_HEADERS *)(p + ((IMAGE_DOS_HEADER *)p)->e_lfanew))->OptionalHeader.SizeOfImage); }
        else if (i == 12) { GetModuleFileNameW(NULL, w, MAX_PATH); f = CreateFileW(w, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL); s = CreateFileMappingW(f, NULL, PAGE_READONLY | 0x11000000, 0, 0, NULL); p = MapViewOfFile(s, FILE_MAP_READ, 0, 0, 0); q = (BYTE *)GetModuleHandleW(NULL); if (!p) SAY("no view %lu", GetLastError()); else region_row(p, p, ((IMAGE_NT_HEADERS *)(q + ((IMAGE_DOS_HEADER *)q)->e_lfanew))->OptionalHeader.SizeOfImage); }
        else if (i < 15) { p = SA2(NULL, NULL, 0x30000, RES | PH, PAGE_NOACCESS); if (i == 14) SA2(NULL, p, 0x30000, RES | COM | 0x4000, PAGE_READWRITE); region_row(p, p, 0); }
        else if (i == 15) { p = VirtualAlloc(NULL, 0x30000, RES, PAGE_READWRITE); VirtualFree(p, 0, MEM_RELEASE); region_row(p, p, 0); } else if (i == 16) { MEMORY_BASIC_INFORMATION m; VirtualQuery(&k, &m, sizeof m); region_row(&k, m.AllocationBase, 0); } else region_row(i == 20 ? NULL : (void *)((ULONG_PTR)-1 << (B64 ? 47 : 31)), NULL, 0);
        put_row(); }
    for (i = 0; i < 4; i++) if (CASE("%s", i == 0 ? "call.size_one_too_small" : i == 1 ? "call.size_larger" : i == 2 ? "call.class_1" : "call.no_place_for_the_length")) { Reg r; SIZE_T z = 77; BOOL b = 0; void *p = VirtualAlloc(NULL, 4096, RES | COM, PAGE_READWRITE); o_[0] = 0; SetLastError(77); TRY b = KB(BOOL, "QueryVirtualMemoryInformation", HANDLE, const void *, int, void *, SIZE_T, SIZE_T *)(GetCurrentProcess(), p, i == 2, &r, offsetof(Reg, more) + (i == 0 ? (SIZE_T)-1 : i == 1 ? 16 : 0), i == 3 ? NULL : &z); CATCH if (g_exc) SAY("exception=%08lX", g_exc); else SAY("%d/%lu returned=%d", b, b ? 0 : GetLastError(), (int)z); put_row(); }
}
/* ==== copy ==== */
/* two pages around a 64 KB border; free: nothing is behind the border */
static BYTE *two(HANDLE c, int free_) { BYTE *p = VirtualAllocEx(c, NULL, 0x20000, RES | COM, PAGE_READWRITE); if (p && free_) { VirtualFreeEx(c, p, 0, MEM_RELEASE); p = VirtualAllocEx(c, p, 0x10000, RES | COM, PAGE_READWRITE); } return p ? p + 0xF000 : NULL; }
static void grp_copy(int arg)
{
    static const char *const b[] = { "PAGE_NOACCESS", "PAGE_READONLY", "PAGE_READWRITE|PAGE_GUARD", "reserved", "free", "PAGE_READWRITE", "PAGE_EXECUTE_READ" }; static const DWORD pr[] = { PAGE_NOACCESS, PAGE_READONLY, PAGE_READWRITE | PAGE_GUARD, 0, 0, PAGE_READWRITE, PAGE_EXECUTE_READ }; int k, i, own; (void)arg;
    for (own = 0; own < 2; own++) for (k = 0; k < 4; k++) for (i = 0; i < 7; i++) if (CASE("%s.%s.second_page_%s", own ? "own_process" : "child", k == 0 ? "read.target" : k == 1 ? "read.source" : k == 2 ? "write.source" : "write.target", b[i])) {
        HANDLE c = own ? GetCurrentProcess() : twin(); BYTE *here, *there, *bad; static BYTE buf[0x2000]; SIZE_T n = 77, n2 = 77; BOOL r; LONG s; DWORD old, e; HANDLE bh; int j; ULONG got; o_[0] = 0; if (k == 0 || k == 2) { there = two(c, 0); here = two(GetCurrentProcess(), i == 4); } else { here = two(GetCurrentProcess(), 0); there = two(c, i == 4); } if (!there) { SAY("no memory in the child %lu", GetLastError()); put_row(); continue; }
        memset(buf, k == 0 || k == 1 ? 0xCC : 0xAA, sizeof buf); if (k < 2) { memset(buf, 0xAA, sizeof buf); WriteProcessMemory(c, there, buf, i == 4 ? 0x1000 : 0x2000, NULL); memset(here, 0xCC, i == 4 ? 0x1000 : 0x2000); } else { memset(here, 0xAA, i == 4 ? 0x1000 : 0x2000); memset(buf, 0xCC, sizeof buf); WriteProcessMemory(c, there, buf, i == 4 ? 0x1000 : 0x2000, NULL); }
        bad = k == 0 || k == 2 ? here : there; bh = k == 0 || k == 2 ? GetCurrentProcess() : c; if (i == 3) VirtualFreeEx(bh, bad + 0x1000, 0x1000, MEM_DECOMMIT); else if (i == 4) { MEMORY_BASIC_INFORMATION m; memset(&m, 0, sizeof m); VirtualQueryEx(bh, bad + 0x1000, &m, sizeof m); if (m.State != MEM_FREE) SAY("(the page behind is not free) "); } else VirtualProtectEx(bh, bad + 0x1000, 0x1000, pr[i], &old);
        SetLastError(77); if (k < 2) r = ReadProcessMemory(c, there + 0x800, here + 0x800, 0x1000, &n); else r = WriteProcessMemory(c, there + 0x800, here + 0x800, 0x1000, &n); e = r ? 0 : GetLastError(); SAY("%d/%lu count=%lX", r, e, (ULONG)n);
        memset(buf, 0, sizeof buf); if (k < 2) memcpy(buf, here, 0x1000); else ReadProcessMemory(c, there, buf, 0x1000, &n2); for (j = 0; j < 0x1000 && buf[j] == 0xCC; j++) ; for (got = 0; j + (int)got < 0x1000 && buf[j + (int)got] == 0xAA; got++) ; SAY(" first page: %lX bytes from +%X", got, j);
        n = 77; if (k < 2) s = NT(LONG, "NtReadVirtualMemory", HANDLE, const void *, void *, SIZE_T, SIZE_T *)(c, there + 0x800, here + 0x800, 0x1000, &n); else s = NT(LONG, "NtWriteVirtualMemory", HANDLE, void *, const void *, SIZE_T, SIZE_T *)(c, there + 0x800, here + 0x800, 0x1000, &n); SAY("; Nt=%08lX count=%lX", s, (ULONG)n);
        if (!own) { TerminateProcess(c, 0); CloseHandle(c); } put_row(); }
}
/* ==== undo ==== */
static void grp_undo(int arg)
{
    static const char *const f[] = { "VirtualAlloc", "VirtualAlloc2", "NtAllocateVirtualMemoryEx", "NtAllocateVirtualMemory" }, *const st[] = { "after_MEM_RESET", "after_MEM_RESET_and_a_write", "without_MEM_RESET", "reserved_page", "free_page", "twice", "half_reserved", "file_view", "address_NULL", "with_MEM_COMMIT", "PAGE_NOACCESS_wanted", "after_MEM_RESET.two_of_four_pages" }; int k, i; (void)arg;
    for (k = 0; k < 4; k++) for (i = 0; i < 12; i++) if (CASE("%s.%s", f[k], st[i])) { BYTE *p = VirtualAlloc(NULL, 0x4000, RES | (i == 3 ? 0 : COM), PAGE_READWRITE), *a; int t; ULONG ty = UNDO | (i == 9 ? COM : 0), pr = i == 10 ? PAGE_NOACCESS : PAGE_READWRITE; SIZE_T z = i == 11 ? 0x2000 : 0x4000; o_[0] = 0; if (i != 3) memset(p, 0x5A, 0x4000);
        if (i == 0 || i == 1 || i == 5 || i > 8) SAY("reset=%s ", VirtualAlloc(p, 0x4000, MEM_RESET, PAGE_READWRITE) == p ? "yes" : "no"); if (i == 1) p[0] = 1; if (i == 4) VirtualFree(p, 0, MEM_RELEASE); if (i == 6) VirtualFree(p + 0x2000, 0x2000, MEM_DECOMMIT); if (i == 7) { HANDLE s = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 0x4000, NULL); p = MapViewOfFile(s, FILE_MAP_WRITE, 0, 0, 0); memset(p, 0x5A, 0x4000); } a = i == 8 ? NULL : p;
        for (t = 0; t < (i == 5 ? 2 : 1); t++) { if (k < 2) { void *r; SetLastError(77); r = k ? SA2(NULL, a, z, ty, pr) : VirtualAlloc(a, z, ty, pr); SAY("%s/%lu ", !r ? "NULL" : r == a ? "same address" : "another", r ? 0 : GetLastError()); } else { void *q = a; SIZE_T y = z; LONG s = k == 2 ? NTA(GetCurrentProcess(), &q, &y, ty, pr) : NT(LONG, "NtAllocateVirtualMemory", HANDLE, void **, ULONG_PTR, SIZE_T *, ULONG, ULONG)(GetCurrentProcess(), &q, 0, &y, ty, pr); SAY("%08lX ", s); } }
        if (i != 3 && i != 4 && i != 6) { MEMORY_BASIC_INFORMATION m; VirtualQuery(p, &m, sizeof m); SAY("protect=%lX", m.Protect); if (m.Protect == 4) SAY(" data=%02X %02X", p[1], p[0x3FFF]); } put_row(); }
}
/* ==== place ==== */
static void grp_place(int arg)
{
    int own; (void)arg;
    for (own = 1; own >= 0; own--) {
        HANDLE c, s; BYTE *p, *v; MEMORY_BASIC_INFORMATION m; int k; void *(WINAPI *map3)(HANDLE, HANDLE, void *, ULONG64, SIZE_T, ULONG, ULONG, void *, ULONG) = (void *)GET(GetModuleHandleW(L"kernelbase.dll"), "MapViewOfFile3"); BOOL (WINAPI *un2)(HANDLE, void *, ULONG) = (void *)GET(GetModuleHandleW(L"kernelbase.dll"), "UnmapViewOfFile2");
        if (!CASE("%s", own ? "own_process" : "child")) continue; o_[0] = 0; c = own ? GetCurrentProcess() : twin();
#define E(n, x) do { int ok_; SetLastError(77); ok_ = !!(x); SAY(" %s=%d/%lu", n, ok_, ok_ ? 0 : GetLastError()); } while (0)
#define ST(at) do { memset(&m, 0, sizeof m); VirtualQueryEx(c, p + (at), &m, sizeof m); SAY("[%lX:%lX/%lX/%lX]", (ULONG)(at), m.State, (ULONG)m.RegionSize, m.Type); } while (0)
        p = SA2(c, NULL, 0x40000, RES | PH, PAGE_NOACCESS); SAY("reserve=%d/%lu", !!p, p ? 0 : GetLastError()); ST(0); E("split", VirtualFreeEx(c, p, 0x10000, MEM_RELEASE | 2)); ST(0); ST(0x10000); E("replace_wrong_size", SA2(c, p, 0x20000, RES | COM | 0x4000, PAGE_READWRITE)); E("replace_by_memory", SA2(c, p, 0x10000, RES | COM | 0x4000, PAGE_READWRITE) == p); ST(0);
        s = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 0x30000, NULL); v = map3 ? map3(s, c, p + 0x10000, 0, 0x30000, 0x4000, PAGE_READWRITE, NULL, 0) : NULL; SAY(" replace_by_view=%d/%lu", v == p + 0x10000, v ? 0 : GetLastError()); ST(0x10000); E("unmap_keep", un2 && un2(c, p + 0x10000, 2)); ST(0x10000); E("free_keep", VirtualFreeEx(c, p, 0, MEM_RELEASE | 2)); ST(0); E("coalesce", VirtualFreeEx(c, p, 0x40000, MEM_RELEASE | 1)); ST(0); E("free_all", VirtualFreeEx(c, p, 0, MEM_RELEASE)); ST(0); (void)k;
        { void *q = NULL; SIZE_T z = 0x20000; LONG r = NTA(c, &q, &z, RES | PH, PAGE_NOACCESS); SAY(" Nt reserve=%08lX", r); z = 0x10000; r = NT(LONG, "NtFreeVirtualMemory", HANDLE, void **, SIZE_T *, ULONG)(c, &q, &z, MEM_RELEASE | 2); SAY(" split=%08lX", r); z = 0x10000; r = NTA(c, &q, &z, RES | COM | 0x4000, PAGE_READWRITE); SAY(" replace=%08lX", r); z = 0x20000; r = NT(LONG, "NtFreeVirtualMemory", HANDLE, void **, SIZE_T *, ULONG)(c, &q, &z, MEM_RELEASE | 1); SAY(" coalesce_too_early=%08lX", r); }
        if (!own) { TerminateProcess(c, 0); CloseHandle(c); } put_row(); }
}
/* ==== timer ==== */
static DWORD t_out; static volatile LONG t_n; static LONG CALLBACK t_veh(EXCEPTION_POINTERS *e) { char b[120]; if (InterlockedIncrement(&t_n) > 3) return 0; snprintf(b, sizeof b, "exception=%08lX flags=%lX parameters=%lu %lX ", e->ExceptionRecord->ExceptionCode, e->ExceptionRecord->ExceptionFlags, e->ExceptionRecord->NumberParameters, (DWORD)e->ExceptionRecord->ExceptionInformation[0]); { DWORD w; WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), b, (DWORD)strlen(b), &w, NULL); } return 0; }
static const char *const tk[] = { "PAGE_READONLY", "PAGE_NOACCESS", "freed", "untouched" };
static int kid_timer(int k)
{
    int per = k < 4, w = k & 3; BYTE *p = VirtualAlloc(NULL, 4096, RES | COM, PAGE_EXECUTE_READWRITE); DWORD old, n; UINT id; char b[60]; SetErrorMode(3 | 0x8000); if (B64) p[0] = 0xC3; else { p[0] = 0xC2; p[1] = 0x14; p[2] = 0; } AddVectoredExceptionHandler(1, t_veh); (void)t_out;
    id = timeSetEvent(per ? 50 : 200, 1, (LPTIMECALLBACK)(void *)p, 0, per ? TIME_PERIODIC : TIME_ONESHOT); Sleep(per ? 170 : 20); if (w < 2) VirtualProtect(p, 4096, w ? PAGE_NOACCESS : PAGE_READONLY, &old); else if (w == 2) VirtualFree(p, 0, MEM_RELEASE); Sleep(700); snprintf(b, sizeof b, "the program goes on, timeKillEvent=%u ", timeKillEvent(id)); WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), b, (DWORD)strlen(b), &n, NULL); return id ? 5 : 6;
}
static void grp_timer(int arg)
{
    int i; (void)arg;
    for (i = 0; i < 8; i++) if (CASE("timeSetEvent.%s.callback_page_%s", i < 4 ? "periodic" : "one_shot", tk[i & 3])) { WCHAR a[30], me[MAX_PATH], o[MAX_PATH]; HANDLE p, h = outfile(o, 5); DWORD c = 0, w; char *b; o_[0] = 0; GetModuleFileNameW(NULL, me, MAX_PATH); _snwprintf(a, 30, L"timer %d", i); p = start(me, a, h); if (!p) { SAY("not started %lu", GetLastError()); put_row(); continue; } w = WaitForSingleObject(p, 6000); if (w) TerminateProcess(p, 0xDEAD); WaitForSingleObject(p, 1000); GetExitCodeProcess(p, &c); CloseHandle(p); b = slurp(h); SAY("%s; exit code=%lX%s", b, c, w ? " (ended by force)" : ""); free(b); put_row(); }
}
/* ==== pending ==== */
static SOCKET sv_l; static int sv_port; static HANDLE sv_go; static BYTE *big; static long cb_n; static char cb_s[900];
static DWORD WINAPI server(void *p) { (void)p; for (;;) { SOCKET c = accept(sv_l, NULL, NULL); char b[4096]; DWORD ms = 400; if (c == INVALID_SOCKET) return 0; WaitForSingleObject(sv_go, 9000); setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, (void *)&ms, sizeof ms); while (recv(c, b, 4096, 0) > 0) ; send(c, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok", 59, 0); shutdown(c, SD_SEND); while (recv(c, b, 4096, 0) > 0) ; closesocket(c); } }
static void serve(void) { struct sockaddr_in a; int z = sizeof a, b = 4096; WSADATA wd; WSAStartup(MAKEWORD(2, 2), &wd); memset(&a, 0, sizeof a); a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK); sv_l = socket(AF_INET, SOCK_STREAM, 0); setsockopt(sv_l, SOL_SOCKET, SO_RCVBUF, (void *)&b, sizeof b); bind(sv_l, (void *)&a, sizeof a); listen(sv_l, 5); getsockname(sv_l, (void *)&a, &z); sv_port = ntohs(a.sin_port); sv_go = CreateEventW(NULL, 1, 0, NULL); CloseHandle(CreateThread(NULL, 0, server, NULL, 0, NULL)); }
static CRITICAL_SECTION cbl; static void CALLBACK http_cb(HINTERNET h, DWORD_PTR x, DWORD st, void *i, DWORD n) { (void)h; (void)x; (void)n; if (!(st & 0x7E0000)) return; EnterCriticalSection(&cbl); cb_n++; if (strlen(cb_s) < 700) { if (st == 0x200000 && i) sprintf(cb_s + strlen(cb_s), " error(function %lu, %lu)", (DWORD)((WINHTTP_ASYNC_RESULT *)i)->dwResult, ((WINHTTP_ASYNC_RESULT *)i)->dwError); else sprintf(cb_s + strlen(cb_s), " %s", st == 0x20000 ? "headers" : st == 0x40000 ? "data" : st == 0x80000 ? "read" : st == 0x100000 ? "written" : st == 0x400000 ? "sent" : "other"); } LeaveCriticalSection(&cbl); }
static void said(const char *t) { EnterCriticalSection(&cbl); SAY(" {%s:%s}", t, cb_s); cb_s[0] = 0; LeaveCriticalSection(&cbl); }
static void grp_pending(int arg)
{
    static const char *const n[] = { "WinHttpReceiveResponse", "WinHttpSendRequest", "WinHttpWriteData", "WinHttpQueryDataAvailable", "WinHttpReadData", "WinHttpCloseHandle", "nothing" }; int i, k; (void)arg; big = VirtualAlloc(NULL, 0x1000000, RES | COM, PAGE_READWRITE); InitializeCriticalSection(&cbl); serve();
    for (k = 0; k < 2; k++) for (i = 0; i < 7; i++) if (CASE("asynchronous%s.WriteData_waits.%s", k ? ".chunked" : "", n[i])) { HINTERNET s, c, r; BOOL b; static BYTE rd[64]; DWORD e; o_[0] = 0; s = WinHttpOpen(L"q", WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, WINHTTP_FLAG_ASYNC); WinHttpSetTimeouts(s, 3000, 3000, 6000, 6000); WinHttpSetStatusCallback(s, http_cb, WINHTTP_CALLBACK_FLAG_ALL_COMPLETIONS, 0); c = WinHttpConnect(s, L"127.0.0.1", (INTERNET_PORT)sv_port, 0); r = WinHttpOpenRequest(c, L"POST", L"/x", NULL, NULL, NULL, 0);
        b = WinHttpSendRequest(r, k ? L"Transfer-Encoding: chunked\r\n" : NULL, k ? (DWORD)-1 : 0, NULL, 0, k ? WINHTTP_IGNORE_REQUEST_TOTAL_LENGTH : 0x2000000, 0); SAY("send=%d", b); Sleep(200); said("then"); SetLastError(77); b = WinHttpWriteData(r, big, 0x1000000, NULL); SAY(" write=%d/%lu", b, b ? 0 : GetLastError()); Sleep(200); said("while it waits"); SetLastError(77);
        b = i == 0 ? WinHttpReceiveResponse(r, NULL) : i == 1 ? WinHttpSendRequest(r, NULL, 0, NULL, 0, 0, 0) : i == 2 ? WinHttpWriteData(r, big, 100, NULL) : i == 3 ? WinHttpQueryDataAvailable(r, NULL) : i == 4 ? WinHttpReadData(r, rd, 10, NULL) : i == 5 ? WinHttpCloseHandle(r) : 1; e = GetLastError(); SAY(" call=%d/%lu", b, b ? 0 : e); Sleep(200); said("before the server reads"); SetEvent(sv_go); Sleep(900); said("afterwards"); if (i != 5) { SetLastError(77); b = WinHttpReceiveResponse(r, NULL); SAY(" receive=%d/%lu", b, b ? 0 : GetLastError()); Sleep(600); said("at the end"); } put_row(); NEXT_PROCESS(); }
}
/* ==== delay ==== */
typedef struct { DWORD Attributes, DllName, ModuleHandle, Iat, Int, BoundIat, UnloadInfo, Stamp; } Dld;
typedef struct { ULONG Size; const Dld *Desc; void **Thunk; const char *Dll; struct { ULONG ByName; union { const char *Name; ULONG Ordinal; } u; } Api; void *Base, *Unused; ULONG LastError; } Dinf;
static struct { char dll[40]; struct { WORD hint; char n[40]; } fn; HMODULE mod; ULONG_PTR iat[2], in[2]; Dld d; } dl_; static int dl_give;
static DWORD WINAPI dl_func(void) { return 0x1440; } static DWORD WINAPI dl_stub(void) { return 0x1441; }
static void *WINAPI dl_hook(ULONG reason, Dinf *i) { SAY(" {hook reason=%lu size=%lu(%d expected) descriptor=%s thunk=%s dll=%s %s=", reason, i->Size, (int)sizeof *i, i->Desc == &dl_.d ? "right" : "ANOTHER", i->Thunk == (void **)&dl_.iat[0] ? "right" : "ANOTHER", i->Dll ? i->Dll : "NULL", i->Api.ByName ? "name" : "ordinal"); if (i->Api.ByName) SAY("%s", i->Api.u.Name ? i->Api.u.Name : "NULL"); else SAY("%lu", i->Api.u.Ordinal); SAY(" base=%s error=%lu(%lX)}", i->Base ? "set" : "NULL", i->LastError, i->LastError); return dl_give ? (void *)dl_func : NULL; }
static void *WINAPI dl_sys(const char *dll, const char *fn) { SAY(" {system hook dll=%s function=", dll ? dll : "NULL"); if ((ULONG_PTR)fn < 0x10000) SAY("#%d}", (int)(ULONG_PTR)fn); else SAY("%s}", fn); return dl_give ? (void *)dl_func : NULL; }
static void grp_delay(int arg)
{
    static const struct { const char *n, *dll, *fn; int ord; } c[] = { { "all_there", "version.dll", "GetFileVersionInfoSizeW", 0 }, { "dll_missing", "q1440missing.dll", "Foo", 0 }, { "function_missing", "version.dll", "Q1440Foo", 0 }, { "ordinal_missing", "version.dll", NULL, 4999 }, { "dll_missing_by_ordinal", "q1440missing.dll", NULL, 7 }, { "dll_is_not_an_image", "q1440bad.dll", "Foo", 0 } }; static const char *const h[] = { "no_hook", "hook_gives_NULL", "hook_gives_a_function", "system_hook_of_kernel32", "own_system_hook.gives_NULL", "own_system_hook.gives_a_function", "entry_points_outside_the_image" }; int i, k; BYTE *base = (BYTE *)GetModuleHandleW(NULL); typedef void *(WINAPI *Res)(void *, const Dld *, void *, void *, void **, ULONG); Res res = (Res)GET(g_k32, "ResolveDelayLoadedAPI"); void *sys = GET(g_k32, "DelayLoadFailureHook"); ULONG_PTR first; (void)arg;
#define RVA(x) ((DWORD)((BYTE *)(x) - base))
    for (i = 0; i < 6; i++) for (k = 0; k < 7; k++) if (CASE("%s.%s", c[i].n, h[k])) { void *r = NULL; DWORD e = 0; int t; o_[0] = 0; if (!res) { SKIPROW("no ResolveDelayLoadedAPI"); continue; } if (i == 5) { WCHAR f[MAX_PATH]; drop(path_in(f, L"q1440bad.dll"), "not an image", 12); SetDllDirectoryW(g_dir); } memset(&dl_, 0, sizeof dl_); strcpy(dl_.dll, c[i].dll); if (c[i].fn) strcpy(dl_.fn.n, c[i].fn); dl_.in[0] = c[i].fn ? (ULONG_PTR)RVA(&dl_.fn) : (ULONG_PTR)c[i].ord | ((ULONG_PTR)1 << (sizeof(void *) * 8 - 1)); first = k == 6 ? (ULONG_PTR)0x1440 : (ULONG_PTR)dl_stub; dl_.iat[0] = first; dl_.d.Attributes = 1; dl_.d.DllName = RVA(dl_.dll); dl_.d.ModuleHandle = RVA(&dl_.mod); dl_.d.Iat = RVA(dl_.iat); dl_.d.Int = RVA(dl_.in); dl_give = k == 2 || k == 5;
        for (t = 0; t < 2; t++) { g_exc = 0; TRY SetLastError(77); r = res(base, &dl_.d, k == 1 || k == 2 ? (void *)dl_hook : NULL, k == 3 ? sys : k == 4 || k == 5 ? (void *)dl_sys : NULL, (void **)&dl_.iat[0], 0); e = GetLastError(); CATCH if (g_exc) { SAY(" exception=%08lX parameters=%lu", g_exc, g_xn); g_exc = 0; } else SAY(" result=%s error=%lu", !r ? "NULL" : r == (void *)dl_func ? "the hook's function" : r == (void *)first ? "the old entry" : "a function", e); SAY(" table entry=%s module=%s;", dl_.iat[0] == first ? "untouched" : dl_.iat[0] == (ULONG_PTR)r ? "the result" : "something else", dl_.mod ? "set" : "NULL"); } put_row(); NEXT_PROCESS(); }
}
/* ==== clock ==== */
typedef struct { DWORD dl; LONG dh; DWORD rl; LONG rh; UINT src, tgt, uniq; } Tid;
static HMODULE dc; typedef HRESULT (WINAPI *Fid)(int, UINT64 *); typedef HRESULT (WINAPI *Fst)(UINT64, UINT64 *, UINT, Tid *, UINT *); typedef HRESULT (WINAPI *Fts)(UINT64, const Tid *, void *); typedef DWORD (WINAPI *Fwt)(UINT, const HANDLE *, DWORD); typedef HRESULT (WINAPI *Fbo)(BOOL);
static void clk_stat(UINT64 id, int st, UINT n, int tg, int cnt) { static UINT64 s[8]; static Tid t[8]; UINT c = 77; HRESULT r = 0; memset(s, 0x55, sizeof s); memset(t, 0x55, sizeof t); TRY r = ((Fst)GET(dc, "DCompositionGetStatistics"))(id, st ? s : NULL, n, tg ? t : NULL, cnt ? &c : NULL); CATCH if (g_exc) SAY("exception=%08lX", g_exc); else { SAY("%08lX targets=%u", r, c); if (st) SAY(" start=%s target=%s period=%s", s[0] == 0x5555555555555555ull ? "untouched" : s[0] ? "set" : "0", s[1] == 0x5555555555555555ull ? "untouched" : s[1] ? "set" : "0", s[2] == 0x5555555555555555ull ? "untouched" : s[2] ? "set" : "0"); if (tg) SAY(" first id=%s", t[0].uniq == 0x55555555 ? "untouched" : "set"); } }
static void clk_tstat(UINT64 id, const Tid *t, int st) { static UINT64 s[32]; HRESULT r = 0; memset(s, 0x55, sizeof s); TRY r = ((Fts)GET(dc, "DCompositionGetTargetStatistics"))(id, t, st ? s : NULL); CATCH if (g_exc) SAY("exception=%08lX", g_exc); else SAY("%08lX output=%s", r, s[0] == 0x5555555555555555ull ? "untouched" : "set"); }
static void grp_clock(int arg)
{
    static const char *const n[] = { "WaitForCompositorClock.0_handles", "WaitForCompositorClock.0_handles.timeout_0", "WaitForCompositorClock.set_event", "WaitForCompositorClock.unset_event", "WaitForCompositorClock.count_32", "WaitForCompositorClock.count_33", "WaitForCompositorClock.count_63", "WaitForCompositorClock.count_64", "WaitForCompositorClock.count_65", "WaitForCompositorClock.bad_handle", "WaitForCompositorClock.count_1_NULL", "WaitForCompositorClock.handle_NULL", "WaitForCompositorClock.count_2_same_handle", "WaitForCompositorClock.mutex_owned_by_nobody", "WaitForCompositorClock.INFINITE" };
    HRESULT r = 0; int i; (void)arg; dc = LoadLibraryW(L"dcomp.dll"); if (!dc || !GET(dc, "DCompositionGetFrameId")) { if (CASE("all")) SKIPROW("no clock functions in dcomp.dll"); return; }
    for (i = 0; i < 15; i++) if (CASE("%s", n[i])) { HANDLE h[70], ev = CreateEventW(NULL, 1, i == 2 || i == 12, NULL); DWORD w = 77, t; int j, c = i == 2 || i == 3 || i == 9 || i == 10 || i == 11 || i == 13 ? 1 : i == 4 ? 32 : i == 5 ? 33 : i == 6 ? 63 : i == 7 ? 64 : i == 8 ? 65 : i == 12 ? 2 : 0; Fwt f = (Fwt)GET(dc, "DCompositionWaitForCompositorClock"); o_[0] = 0; for (j = 0; j < 70; j++) h[j] = i == 12 || c == 1 ? ev : CreateEventW(NULL, 1, 0, NULL); if (i == 9) h[0] = SENT; if (i == 11) h[0] = NULL; if (i == 13) h[0] = CreateMutexW(NULL, 0, NULL); f(0, NULL, 100); t = GetTickCount(); SetLastError(77); TRY w = f((UINT)c, i == 10 ? NULL : h, i == 1 ? 0 : i == 14 ? INFINITE : 200); CATCH if (g_exc) SAY("exception=%08lX", g_exc); else SAY("%08lX error=%lu after %s", w, GetLastError(), GetTickCount() - t < 150 ? "less than 150 ms" : "150 ms or more"); put_row(); }
    for (i = -1; i < 5; i++) if (CASE("GetFrameId.type_%d", i)) { UINT64 v = 0x5555; o_[0] = 0; SAY("%08lX value=%s", ((Fid)GET(dc, "DCompositionGetFrameId"))(i, &v), v == 0x5555 ? "untouched" : v ? "set" : "0"); put_row(); }
    if (CASE("GetFrameId.NULL")) { o_[0] = 0; TRY r = ((Fid)GET(dc, "DCompositionGetFrameId"))(0, NULL); CATCH if (g_exc) SAY("exception=%08lX", g_exc); else SAY("%08lX", r); put_row(); }
    if (CASE("GetFrameId.order_of_the_types")) { UINT64 a = 0, b = 0, c = 0; Fid f = (Fid)GET(dc, "DCompositionGetFrameId"); o_[0] = 0; f(0, &a); f(1, &b); f(2, &c); SAY("created - confirmed=%lld completed - confirmed=%lld", (long long)(b - a), (long long)(c - a)); put_row(); }
    for (i = 0; i < 12; i++) if (CASE("GetStatistics.%s", i == 0 ? "newest" : i == 1 ? "frame_0" : i == 2 ? "frame_1" : i == 3 ? "future" : i == 4 ? "one_after_the_newest" : i == 5 ? "100000_before" : i == 6 ? "10_before" : i == 7 ? "all_ones" : i == 8 ? "statistics_NULL" : i == 9 ? "count_4_targets_NULL" : i == 10 ? "count_0_targets_given" : "number_of_targets_NULL")) { UINT64 id = 0; o_[0] = 0; ((Fid)GET(dc, "DCompositionGetFrameId"))(2, &id); clk_stat(i == 1 ? 0 : i == 2 ? 1 : i == 3 ? id + 1000000 : i == 4 ? id + 1 : i == 5 ? id - 100000 : i == 6 ? id - 10 : i == 7 ? ~(UINT64)0 : id, i != 8, i == 10 ? 0 : i == 0 || i > 8 ? 4 : 0, i == 0 || i == 10 || i == 11, i != 11); put_row(); }
    for (i = 0; i < 7; i++) if (CASE("GetTargetStatistics.%s", i == 0 ? "first_target" : i == 1 ? "unknown_target" : i == 2 ? "frame_0" : i == 3 ? "future" : i == 4 ? "target_NULL" : i == 5 ? "statistics_NULL" : "100000_before")) { UINT64 id = 0, s[8]; Tid t[8]; UINT c = 0; o_[0] = 0; memset(t, 0, sizeof t); ((Fid)GET(dc, "DCompositionGetFrameId"))(2, &id); ((Fst)GET(dc, "DCompositionGetStatistics"))(id, s, 8, t, &c); SAY("targets=%u ", c); if (i == 1) t[0].uniq = 0x1440, t[0].src = 99; clk_tstat(i == 2 ? 0 : i == 3 ? id + 1000000 : i == 6 ? id - 100000 : id, i == 4 ? NULL : t, i != 5); put_row(); }
    for (i = 0; i < 3; i++) if (CASE("BoostCompositorClock.%d", i)) { o_[0] = 0; SAY("%08lX", ((Fbo)GET(dc, "DCompositionBoostCompositorClock"))(i)); SAY(" again %08lX", ((Fbo)GET(dc, "DCompositionBoostCompositorClock"))(0)); put_row(); }
}
/* ==== remote ==== */
static void grp_remote(int arg)
{
    static const char *const fn[] = { "RtlEncodeRemotePointer", "RtlDecodeRemotePointer", "EncodeRemotePointer", "DecodeRemotePointer" }; int f, i; (void)arg;
    for (f = 0; f < 4; f++) for (i = 0; i < 8; i++) if (CASE("%s.%s", fn[f], i == 0 ? "own_process" : i == 1 ? "pointer_NULL" : i == 2 ? "process_NULL" : i == 3 ? "result_NULL" : i == 4 ? "bad_handle" : i == 5 ? "an_event" : i == 6 ? "handle_without_rights" : "process_NULL_result_NULL")) { typedef LONG (WINAPI *Fn)(HANDLE, void *, void **); Fn g = (Fn)GET(f < 2 ? g_nt : GetModuleHandleW(L"kernelbase.dll"), fn[f]); void *o = (void *)0x55; LONG r = 0; HANDLE h = i == 2 || i == 7 ? NULL : i == 4 ? SENT : i == 5 ? CreateEventW(NULL, 0, 0, NULL) : i == 6 ? OpenProcess(SYNCHRONIZE, FALSE, GetCurrentProcessId()) : GetCurrentProcess(); void *p = (void *)(ULONG_PTR)0x12345678; o_[0] = 0; if (!g) { SKIPROW("no such function"); continue; } if (i == 1) p = NULL;
        SetLastError(77); TRY r = g(h, p, i == 3 || i == 7 ? NULL : &o); CATCH if (g_exc) SAY("exception=%08lX", g_exc); else { SAY("%08lX error=%lu result=%s", r, GetLastError(), o == (void *)0x55 ? "untouched" : !o ? "0" : (f & 1 ? o == DecodePointer(p) : o == EncodePointer(p)) ? "as with the local function" : o == p ? "as given" : "another"); } put_row(); }
}
static const Group groups[] = { { "region", grp_region, 0, 0, 8000 }, { "copy", grp_copy, 0, 0, 20000 }, { "undo", grp_undo, 0, 0, 8000 }, { "place", grp_place, 0, 0, 8000 }, { "remote", grp_remote, 0, 0, 5000 }, { "clock", grp_clock, 0, 0, 15000 }, { "delay", grp_delay, 0, 0, 12000 }, { "timer", grp_timer, 0, 0, 20000 }, { "pending", grp_pending, 0, 0, 65000 } };
int main(int argc, char **argv) { (void)grp_env; (void)guarded; (void)sv_run; if (argc == 3 && !strcmp(argv[1], "timer")) return kid_timer(atoi(argv[2])); return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440mem4"); }
