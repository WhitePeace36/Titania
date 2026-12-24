/*
 * sweep459_oracle.c - suite "q1440plug29": question 37 with a virtual disk of our own (64 MB, a file in the folder for temporary files): WM_DEVICECHANGE to windows of every kind when its volume comes and goes,
 * and what waits for changes of a folder on it when the disk is detached or dismounted.
 */
#include "run29/member.h"
#include <dbt.h>
#include <winioctl.h>
#ifdef _MSC_VER
#pragma comment(lib, "user32.lib")
#endif
static WCHAR g_v[] = L"T:", g_vhd[MAX_PATH];
static int ours(void) { WCHAR l[64] = L""; ULARGE_INTEGER t; return GetVolumeInformationW(L"T:\\", l, 64, NULL, NULL, NULL, NULL, 0) && !wcscmp(l, L"Q1440P") && GetDiskFreeSpaceExW(L"T:\\", NULL, &t, NULL) && t.QuadPart < 400ULL << 20; }
static DWORD diskpart(const WCHAR *script)
{
    WCHAR f[MAX_PATH], cmd[MAX_PATH + 40]; char a[1600]; DWORD n, code = 0xFFFF; STARTUPINFOW si; PROCESS_INFORMATION pi; HANDLE h = CreateFileW(path_in(f, L"dp.txt"), GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    WideCharToMultiByte(CP_ACP, 0, script, -1, a, sizeof a, NULL, NULL); WriteFile(h, a, (DWORD)strlen(a), &n, NULL); CloseHandle(h); _snwprintf(cmd, MAX_PATH + 40, L"diskpart.exe /s \"%ls\"", f); memset(&si, 0, sizeof si); si.cb = sizeof si;
    if (!CreateProcessW(NULL, cmd, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi)) return 0x10000 | GetLastError(); if (WaitForSingleObject(pi.hProcess, 25000)) TerminateProcess(pi.hProcess, 1); GetExitCodeProcess(pi.hProcess, &code); CloseHandle(pi.hProcess); CloseHandle(pi.hThread); return code;
}
static DWORD disk(int attach) /* 0 detach, 1 attach for good */
{
    struct { ULONG device; GUID vendor; } type; HMODULE m = LoadLibraryW(L"virtdisk.dll"); HANDLE h = NULL; DWORD e; if (!m) return GetLastError(); memset(&type, 0, sizeof type);
    e = ((DWORD (WINAPI *)(void *, const WCHAR *, DWORD, DWORD, void *, HANDLE *))GET(m, "OpenVirtualDisk"))(&type, g_vhd, 0x003F0000, 0, NULL, &h); if (e) return 0x10000 | e;
    e = attach ? ((DWORD (WINAPI *)(HANDLE, void *, DWORD, ULONG, void *, OVERLAPPED *))GET(m, "AttachVirtualDisk"))(h, NULL, 4, 0, NULL, NULL) : ((DWORD (WINAPI *)(HANDLE, DWORD, ULONG))GET(m, "DetachVirtualDisk"))(h, 0, 0); CloseHandle(h); return e;
}
/* ==== the windows ==== */
#undef ready
enum { TOP, HIDDEN, OWNED, POPUP, CHILD, MSGONLY, REG_VOLUME, REG_DISK, REG_HID, REG_ALL, MSGONLY_REG_VOLUME, NW };
static const char *const wn[NW] = { "top", "hidden", "owned", "popup_hidden", "child", "message_only", "reg_volume", "reg_disk", "reg_HID", "reg_all", "message_only.reg_volume" };
static HWND w_[NW]; static struct { short w, type; WPARAM wp; DWORD x; int sent; } ev_[600]; static volatile LONG ne; static CRITICAL_SECTION cs_;
static LRESULT CALLBACK wp_(HWND w, UINT m, WPARAM a, LPARAM l)
{
    int i; if (m != WM_DEVICECHANGE) return DefWindowProcW(w, m, a, l); for (i = 0; i < NW && w_[i] != w; i++) ;
    EnterCriticalSection(&cs_); if (ne < 600 && i < NW) { DEV_BROADCAST_HDR *h = (DEV_BROADCAST_HDR *)l; ev_[ne].w = (short)i; ev_[ne].wp = a; ev_[ne].type = -1; ev_[ne].x = 0; ev_[ne].sent = (InSendMessageEx(NULL) & 0xF) + (InSendMessage() ? 16 : 0); if (a >= 0x8000 && h) { ev_[ne].type = (short)h->dbch_devicetype; if (h->dbch_devicetype == DBT_DEVTYP_VOLUME) ev_[ne].x = ((DEV_BROADCAST_VOLUME *)h)->dbcv_unitmask; else if (h->dbch_devicetype == DBT_DEVTYP_DEVICEINTERFACE) ev_[ne].x = ((DEV_BROADCAST_DEVICEINTERFACE_W *)h)->dbcc_classguid.Data1; } ne++; }
    LeaveCriticalSection(&cs_); return TRUE;
}
static HANDLE ready; static DWORD WINAPI windows(void *x)
{
    static const GUID gv = { 0x53f5630d, 0xb6bf, 0x11d0, { 0x94, 0xf2, 0, 0xa0, 0xc9, 0x1e, 0xfb, 0x8b } }, gd = { 0x53f56307, 0xb6bf, 0x11d0, { 0x94, 0xf2, 0, 0xa0, 0xc9, 0x1e, 0xfb, 0x8b } }, gh = { 0x4d1e55b2, 0xf16f, 0x11cf, { 0x88, 0xcb, 0, 0x11, 0x11, 0, 0, 0x30 } };
    WNDCLASSW c; MSG m; int i; (void)x; memset(&c, 0, sizeof c); c.lpfnWndProc = wp_; c.lpszClassName = L"q29plug"; RegisterClassW(&c);
    for (i = 0; i < NW; i++) { int mo = i == MSGONLY || i == MSGONLY_REG_VOLUME; w_[i] = CreateWindowW(L"q29plug", L"", i == TOP || i == OWNED ? WS_POPUP | WS_VISIBLE : i == CHILD ? WS_CHILD | WS_VISIBLE : i == POPUP ? WS_POPUP : WS_OVERLAPPEDWINDOW, 0, 0, 30, 30, mo ? HWND_MESSAGE : i == CHILD || i == OWNED ? w_[TOP] : NULL, NULL, NULL, NULL);
        if (i == REG_VOLUME || i == REG_DISK || i == REG_HID || i == REG_ALL || i == MSGONLY_REG_VOLUME) { DEV_BROADCAST_DEVICEINTERFACE_W d; memset(&d, 0, sizeof d); d.dbcc_size = sizeof d; d.dbcc_devicetype = DBT_DEVTYP_DEVICEINTERFACE; d.dbcc_classguid = i == REG_DISK ? gd : i == REG_HID ? gh : gv; RegisterDeviceNotificationW(w_[i], &d, i == REG_ALL ? 4 : 0); } }
    SetEvent(ready); while (GetMessageW(&m, NULL, 0, 0) > 0) DispatchMessageW(&m); return 0;
}
static void quiet(void) { LONG n; int i = 0; do { n = ne; Sleep(500); } while (n != ne && ++i < 12); }
static void one(char *t, int k) { sprintf(t, "%lX", (unsigned long)ev_[k].wp); if (ev_[k].type == 2) sprintf(t + strlen(t), "/volume:%s", ev_[k].x == 1u << 19 ? "T" : ev_[k].x ? "another" : "0"); else if (ev_[k].type == 5) sprintf(t + strlen(t), "/interface:%08lX", ev_[k].x); else if (ev_[k].type >= 0) sprintf(t + strlen(t), "/type%d", ev_[k].type); }
static void told(const char *step, DWORD e)
{
    int i, k; quiet(); for (i = 0; i < NW; i++) { char last[60] = ""; int cnt = 0, s = 0, all = 0; if (!CASE("%s.%s", step, wn[i])) continue; BEGIN(); SAY("call=%lu got:", e); for (k = 0; k <= ne; k++) { char t[60] = ""; if (k < ne) { if (ev_[k].w != i) continue; one(t, k); s |= 1 << (ev_[k].sent & 0xF); if (ev_[k].sent & 16) s |= 1 << 16; all++; } if (!strcmp(t, last)) { cnt++; continue; } if (*last) { SAY(" %s", last); if (cnt > 1) SAY("(x%d)", cnt); } strcpy(last, t); cnt = 1; } SAY(all ? " | InSendMessage=%d flags_seen=%X" : " nothing", s >> 16, s & 0xFFFF); put_row(); }
    if (CASE("%s.order_of_the_windows", step)) { int last = -1; BEGIN(); for (k = 0; k < ne && k < 60; k++) { char t[60]; one(t, k); if (last < 0 || ev_[last].wp != ev_[k].wp || ev_[last].x != ev_[k].x) SAY(" | %s:", t); SAY(" %s", wn[ev_[k].w]); last = k; } put_row(); }
    ne = 0;
}
/* ==== waits on a folder of the volume ==== */
static struct { int how; DWORD ms, err, n; int r; HANDLE h, go; volatile LONG done; } wt[6]; static DWORD t0_;
static const char *const hown[] = { "ReadDirectoryChanges.synchronous", "ReadDirectoryChanges.overlapped_event", "ReadDirectoryChanges.port", "FindFirstChangeNotification", "ReadFile.synchronous_of_a_file_afterwards", "ReadDirectoryChanges.of_the_root" };
static DWORD WINAPI waits(void *x)
{
    int i = (int)(INT_PTR)x; static BYTE b[6][4096]; OVERLAPPED o, *po = NULL; ULONG_PTR key; HANDLE port; DWORD n = 0; memset(&o, 0, sizeof o); SetLastError(SEED);
    if (i == 0 || i == 5) { wt[i].h = CreateFileW(i == 5 ? L"T:\\" : L"T:\\d", 1, 7, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL); wt[i].r = ReadDirectoryChangesW(wt[i].h, b[i], 4096, TRUE, 0x17, &n, NULL, NULL); wt[i].err = GetLastError(); }
    if (i == 1) { o.hEvent = CreateEventA(NULL, 1, 0, NULL); wt[i].h = CreateFileW(L"T:\\d", 1, 7, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED, NULL); ReadDirectoryChangesW(wt[i].h, b[i], 4096, TRUE, 0x17, NULL, &o, NULL); wt[i].r = GetOverlappedResult(wt[i].h, &o, &n, TRUE); wt[i].err = GetLastError(); }
    if (i == 2) { wt[i].h = CreateFileW(L"T:\\d", 1, 7, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED, NULL); port = CreateIoCompletionPort(wt[i].h, NULL, 5, 1); ReadDirectoryChangesW(wt[i].h, b[i], 4096, TRUE, 0x17, NULL, &o, NULL); wt[i].r = GetQueuedCompletionStatus(port, &n, &key, &po, INFINITE); wt[i].err = GetLastError(); }
    if (i == 3) { wt[i].h = FindFirstChangeNotificationW(L"T:\\d", TRUE, 0x17); wt[i].r = (int)WaitForSingleObject(wt[i].h, INFINITE); wt[i].err = GetLastError(); }
    if (i == 4) { HANDLE h; wt[i].h = h = CreateFileW(L"T:\\d\\file.txt", GENERIC_READ, 7, NULL, OPEN_EXISTING, FILE_FLAG_NO_BUFFERING, NULL); WaitForSingleObject(wt[4].go, 20000); wt[i].r = ReadFile(h, (void *)(((ULONG_PTR)b[4] + 511) & ~(ULONG_PTR)511), 512, &n, NULL); wt[i].err = GetLastError(); }
    wt[i].ms = GetTickCount() - t0_; wt[i].n = n; InterlockedExchange(&wt[i].done, 1); return 0;
}
static void waiters(const char *step, int how)
{
    HANDLE t[6], v; int i; DWORD e = 0, n; CreateDirectoryW(L"T:\\d", NULL); v = CreateFileW(L"T:\\d\\file.txt", GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 0, NULL); { static char z[4096]; WriteFile(v, z, 4096, &n, NULL); } CloseHandle(v); Sleep(300);
    for (i = 0; i < 6; i++) { memset(&wt[i], 0, sizeof wt[i]); wt[i].go = CreateEventA(NULL, 1, 0, NULL); t[i] = CreateThread(NULL, 0, waits, (void *)(INT_PTR)i, 0, NULL); } Sleep(700); for (i = 0; i < 6; i++) if (wt[i].done) INFO("early", "%s ended before the disk went: r=%d err=%lu", hown[i], wt[i].r, wt[i].err);
    t0_ = GetTickCount(); if (how) { v = CreateFileW(L"\\\\.\\T:", GENERIC_READ | GENERIC_WRITE, 3, NULL, OPEN_EXISTING, 0, NULL); if (!DeviceIoControl(v, FSCTL_DISMOUNT_VOLUME, NULL, 0, NULL, 0, &n, NULL)) e = GetLastError(); CloseHandle(v); } else e = disk(0);
    Sleep(200); SetEvent(wt[4].go); for (i = 0; i < 30; i++) { int k, d = 0; for (k = 0; k < 6; k++) d += wt[k].done; if (d == 6) break; Sleep(100); }
    for (i = 0; i < 6; i++) if (CASE("%s.%s", step, hown[i])) { BEGIN(); SAY("call=%lu ", e); if (!wt[i].done) SAY("still waiting after 3 s"); else { SAY("ended=%s r=%d bytes=%lu", wt[i].ms < 1500 ? "at once" : "later", wt[i].r, wt[i].n); if (wt[i].err == SEED) SAY(" error=kept"); else SAY(" error=%lu", wt[i].err); } put_row(); }
    if (CASE("%s.afterwards", step)) { HANDLE h; BEGIN(); SAY("attributes of the folder=%lX", GetFileAttributesW(L"T:\\d")); if (GetFileAttributesW(L"T:\\d") == INVALID_FILE_ATTRIBUTES) SAY("/%lu", GetLastError()); SAY(" T in GetLogicalDrives=%d", (int)(GetLogicalDrives() >> 19 & 1)); SetLastError(SEED); h = FindFirstChangeNotificationW(L"T:\\d", 0, 1); SAY(" new_notification=%d", h != INVALID_HANDLE_VALUE); if (h == INVALID_HANDLE_VALUE) SAY("/%lu", GetLastError()); else FindCloseChangeNotification(h); put_row(); }
    for (i = 0; i < 6; i++) { if (!wt[i].done) { CancelSynchronousIo(t[i]); if (i == 1 || i == 2) CancelIoEx(wt[i].h, NULL); if (i == 3 || WaitForSingleObject(t[i], 500)) TerminateThread(t[i], 0); } if (wt[i].h && wt[i].h != INVALID_HANDLE_VALUE) { if (i == 3) FindCloseChangeNotification(wt[i].h); else CloseHandle(wt[i].h); } }
}
static void grp_plug(int arg)
{
    WCHAR script[900]; DWORD code, e; int i; (void)arg; path_in(g_vhd, L"p29.vhdx"); if (ours()) { INFO("setup", "a disk of ours is left over, detach=%lu", disk(0)); Sleep(1000); DeleteFileW(g_vhd); } if (GetLogicalDrives() >> 19 & 1) { INFO("setup", "T is taken"); return; }
    InitializeCriticalSection(&cs_); ready = CreateEventA(NULL, 0, 0, NULL); CreateThread(NULL, 0, windows, NULL, 0, NULL); WaitForSingleObject(ready, 3000);
    _snwprintf(script, 900, L"create vdisk file=\"%ls\" maximum=64 type=expandable\r\nselect vdisk file=\"%ls\"\r\nattach vdisk\r\nconvert mbr\r\ncreate partition primary\r\nformat fs=ntfs quick label=Q1440P\r\nassign letter=T\r\n", g_vhd, g_vhd); code = diskpart(script); for (i = 0; i < 20 && !ours(); i++) Sleep(100);
    INFO("setup", "diskpart=%lu ours=%d messages=%d", code, ours(), ne > 0); quiet(); ne = 0; if (!ours()) return;
    e = disk(0); told("detach", e); e = disk(1); told("attach", e); for (i = 0; i < 30 && !ours(); i++) Sleep(100); INFO("again", "ours=%d", ours()); if (!ours()) return;
    waiters("wait.detach", 0); quiet(); ne = 0; e = disk(1); for (i = 0; i < 30 && !ours(); i++) Sleep(100); quiet(); ne = 0; if (!ours()) { INFO("again2", "attach=%lu", e); return; }
    waiters("wait.dismount", 1); told("dismount", 0); disk(0); Sleep(300); DeleteFileW(g_vhd);
}
static const Group groups[] = { { "plug", grp_plug, 0, 0, 75000 } };
int main(int argc, char **argv) { (void)g_v; (void)grp_env; (void)sv_run; (void)sv_rows; (void)drop; (void)run_lines; (void)restart_rows; (void)start; (void)evt; (void)over; (void)member; return frame_main(argc, argv, groups, 1, "q1440plug29"); }
